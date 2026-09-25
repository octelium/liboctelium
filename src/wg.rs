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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::sync::watch;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::errors::{Error, Result};
use crate::host::Host;
use crate::network::NetworkState;
use crate::profile::Profile;
use crate::socket::ProtectedUdpFactory;
use crate::transport::TransportStatus;
use crate::tun::Tun;

// A peer is considered connected as long as its last handshake is younger
// than the WireGuard REJECT_AFTER_TIME.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(180);

pub type WgDevice = Device<(ProtectedUdpFactory, Tun, Tun)>;

pub struct WgEngine {
    device: Arc<WgDevice>,
    peers: HashMap<[u8; 32], Peer>,
    private_key: Zeroizing<[u8; 32]>,
    network: NetworkState,
    is_running: bool,
    status_tx: watch::Sender<TransportStatus>,
}

impl WgEngine {
    pub async fn new(
        host: Arc<Host>,
        tun: Tun,
        cfg: &Config,
        profile: &Profile,
        network: &NetworkState,
        status_tx: watch::Sender<TransportStatus>,
    ) -> Result<WgEngine> {
        debug!("Creating a new WireGuard device");

        let private_key = get_private_key(cfg)?;

        let device = DeviceBuilder::new()
            .with_udp(ProtectedUdpFactory::new(host, profile))
            .with_ip(tun)
            .with_private_key(StaticSecret::from(*private_key))
            .suspended(true)
            .build()
            .await
            .map_err(|e| Error::transport(format!("Could not create the WireGuard device: {e}")))?;

        let mut ret = WgEngine {
            device: Arc::new(device),
            peers: HashMap::new(),
            private_key,
            network: network.clone(),
            is_running: false,
            status_tx,
        };

        ret.update(cfg).await?;

        Ok(ret)
    }

    pub fn device(&self) -> Arc<WgDevice> {
        self.device.clone()
    }

    pub async fn update(&mut self, cfg: &Config) -> Result<()> {
        let private_key = get_private_key(cfg)?;
        if *private_key != *self.private_key {
            debug!("Updating the WireGuard private key");
            self.device
                .set_private_key(StaticSecret::from(*private_key))
                .await
                .map_err(|e| {
                    Error::transport(format!("Could not set the WireGuard private key: {e}"))
                })?;
            self.private_key = private_key;
        }

        let peers = get_peers(cfg);

        let removed: Vec<[u8; 32]> = self
            .peers
            .keys()
            .filter(|k| !peers.contains_key(*k))
            .copied()
            .collect();

        let changed: Vec<Peer> = peers
            .iter()
            .filter(|(k, peer)| match self.peers.get(*k) {
                None => true,
                Some(cur) => !is_peer_equal(cur, peer),
            })
            .map(|(_, peer)| peer.clone())
            .collect();

        if !removed.is_empty() || !changed.is_empty() {
            self.device
                .write(async |d| {
                    for k in &removed {
                        debug!("Removing WireGuard peer");
                        d.remove_peer(&PublicKey::from(*k)).await;
                    }

                    for peer in changed {
                        debug!("Setting WireGuard peer: {:?}", peer.endpoint);
                        d.add_or_update_peer(peer).await;
                    }
                })
                .await
                .map_err(|e| Error::transport(format!("Could not set the WireGuard peers: {e}")))?;
        }

        self.peers = peers;

        self.status_tx.send_replace(TransportStatus {
            gateways: self.peers.len() as u32,
            ..Default::default()
        });

        self.sync(false).await
    }

    pub async fn set_network(&mut self, network: &NetworkState) -> Result<()> {
        let is_changed = network.is_available && network.generation != self.network.generation;
        self.network = network.clone();

        if is_changed && self.is_running {
            debug!("The underlying network has changed. Rebinding the WireGuard device");
        }

        self.sync(is_changed).await
    }

    async fn sync(&mut self, rebind: bool) -> Result<()> {
        let should_run = self.network.is_available && !self.peers.is_empty();

        if !should_run {
            if self.is_running {
                debug!("Suspending the WireGuard device");
                self.device.suspend().await;
                self.is_running = false;
            }
            return Ok(());
        }

        if self.is_running && !rebind {
            return Ok(());
        }

        debug!("Resuming the WireGuard device");

        self.device.suspend().await;
        self.is_running = false;

        self.device
            .resume()
            .await
            .map_err(|e| Error::transport(format!("Could not start the WireGuard device: {e}")))?;

        self.is_running = true;

        Ok(())
    }

    pub async fn stop(self) {
        debug!("Closing the WireGuard device");

        match Arc::try_unwrap(self.device) {
            Ok(device) => device.stop().await,
            Err(device) => {
                warn!("The WireGuard device is still in use. Suspending it");
                device.suspend().await;
            }
        }
    }
}

pub async fn get_connected_gateways(device: &WgDevice) -> u32 {
    device
        .peers()
        .await
        .iter()
        .filter(|p| {
            p.stats
                .last_handshake
                .is_some_and(|d| d < HANDSHAKE_TIMEOUT)
        })
        .count() as u32
}

fn get_private_key(cfg: &Config) -> Result<Zeroizing<[u8; 32]>> {
    cfg.private_key
        .clone()
        .ok_or_else(|| Error::invalid_argument("The WireGuard private key is not set"))
}

fn get_peers(cfg: &Config) -> HashMap<[u8; 32], Peer> {
    let mut ret = HashMap::new();

    for gw in &cfg.gateways {
        let (Some(wg), Some(endpoint)) = (gw.wireguard.as_ref(), gw.get_wireguard_endpoint())
        else {
            debug!("Skipping Gateway without WireGuard info: {}", gw.id);
            continue;
        };

        let peer = Peer::new(PublicKey::from(wg.public_key))
            .with_endpoint(endpoint)
            .with_allowed_ips(cfg.get_gateway_cidrs(gw));

        let mut peer = peer;
        peer.keepalive = Some(cfg.get_keepalive_seconds(wg));

        ret.insert(wg.public_key, peer);
    }

    ret
}

fn is_peer_equal(a: &Peer, b: &Peer) -> bool {
    a.public_key == b.public_key
        && a.endpoint == b.endpoint
        && a.allowed_ips == b.allowed_ips
        && a.keepalive == b.keepalive
}
