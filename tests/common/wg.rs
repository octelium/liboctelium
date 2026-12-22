// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::BytesMut;
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::udp::socket::UdpSocketFactory;
use gotatun::x25519::{PublicKey, StaticSecret};
use gotatun_noise::PresharedKey;
use tokio::sync::mpsc;

use super::free_port;

#[derive(Clone)]
pub struct ChanTun {
    out_tx: mpsc::UnboundedSender<Vec<u8>>,
    in_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>>,
}

impl IpSend for ChanTun {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let _ = self.out_tx.send(packet.into_bytes().to_vec());
        Ok(())
    }
}

impl IpRecv for ChanTun {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let pkt = self
            .in_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;

        let pkt = Packet::from_bytes(BytesMut::from(&pkt[..]))
            .try_into_ip()
            .map_err(|e| io::Error::other(e.to_string()))?;

        Ok(std::iter::once(pkt))
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(1420)
    }
}

pub struct Gateway {
    pub _device: Device<(UdpSocketFactory, ChanTun, ChanTun)>,
    pub port: u16,
    pub public_key: String,
    pub out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pub in_tx: mpsc::UnboundedSender<Vec<u8>>,
}

pub async fn new_gateway(secret: [u8; 32], client_secret: [u8; 32]) -> Gateway {
    new_gateway_with_opts(secret, client_secret, None, free_port()).await
}

pub async fn new_gateway_with_opts(
    secret: [u8; 32],
    client_secret: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    port: u16,
) -> Gateway {
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let (in_tx, in_rx) = mpsc::unbounded_channel();

    let public_key = get_public_key(secret);
    let secret = StaticSecret::from(secret);
    let client_public_key = PublicKey::from(&StaticSecret::from(client_secret));

    let mut peer = Peer::new(client_public_key)
        .with_allowed_ip("10.200.0.0/16".parse().unwrap())
        .with_allowed_ip("fdee:200::/64".parse().unwrap());
    if let Some(preshared_key) = preshared_key {
        peer = peer.with_preshared_key(PresharedKey::from(preshared_key));
    }

    let device = DeviceBuilder::new()
        .with_default_udp()
        .with_listen_port(port)
        .with_ip(ChanTun {
            out_tx,
            in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
        })
        .with_private_key(secret)
        .with_peer(peer)
        .build()
        .await
        .unwrap();

    Gateway {
        _device: device,
        port,
        public_key,
        out_rx,
        in_tx,
    }
}

pub fn get_public_key(secret: [u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(PublicKey::from(&StaticSecret::from(secret)).as_bytes())
}

pub async fn wait_gw_recv(gw: &mut Gateway, pkt: &[u8], timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        while let Some(got) = gw.out_rx.recv().await {
            if got == pkt {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}
