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

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use ipnetwork::IpNetwork;
use netlink_packet_core::{Emitable, NlasIterator, Parseable};
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute,
    WireguardCmd, WireguardDeviceFlags, WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags,
};
use zeroize::{Zeroize, Zeroizing};

use crate::platform::netlink::{Netlink, is_interrupted_err};

const FAMILY_NAME: &str = "wireguard";

const KEY_LEN: usize = 32;

const MAX_MESSAGE_CIDRS: usize = 256;
const MAX_GET_ATTEMPTS: usize = 3;

pub struct Device {
    nl: Netlink,
    family: u16,
    index: u32,
}

#[derive(Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct DeviceState {
    pub public_key: Option<[u8; KEY_LEN]>,
    pub peers: HashMap<[u8; KEY_LEN], PeerState>,
}

#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct PeerState {
    pub preshared_key: Zeroizing<[u8; KEY_LEN]>,
    pub endpoint: Option<SocketAddr>,
    pub keepalive_seconds: u16,
    pub cidrs: HashSet<IpNetwork>,
    pub handshake: Option<Duration>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Default)]
pub struct PeerUpdate {
    pub is_new: bool,
    pub preshared_key: Option<Zeroizing<[u8; KEY_LEN]>>,
    pub endpoint: Option<SocketAddr>,
    pub keepalive_seconds: Option<u16>,
    pub cidrs: Option<Vec<IpNetwork>>,
}

struct Attributes(Vec<WireguardAttribute>);

impl Drop for Attributes {
    fn drop(&mut self) {
        for attr in &mut self.0 {
            match attr {
                WireguardAttribute::PrivateKey(key) => key.zeroize(),
                WireguardAttribute::Peers(peers) => {
                    for attr in peers.iter_mut().flat_map(|p| p.0.iter_mut()) {
                        if let WireguardPeerAttribute::PresharedKey(key) = attr {
                            key.zeroize();
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Device {
    pub fn open(index: u32) -> io::Result<Device> {
        let mut nl = Netlink::new_generic()?;

        Ok(Device {
            family: nl.get_family_id(FAMILY_NAME)?,
            nl,
            index,
        })
    }

    pub fn set_private_key(&mut self, key: &[u8; KEY_LEN]) -> io::Result<()> {
        self.set(vec![WireguardAttribute::PrivateKey(get_clamped_key(key))])
    }

    pub fn expire_sessions(&mut self, key: &[u8; KEY_LEN]) -> io::Result<()> {
        let mut key = Zeroizing::new(get_clamped_key(key));
        key[0] |= 1;

        self.set(vec![WireguardAttribute::PrivateKey(*key)])
    }

    pub fn set_peer(&mut self, key: &[u8; KEY_LEN], arg: &PeerUpdate) -> io::Result<()> {
        for peer in get_peer_messages(key, arg) {
            self.set(vec![WireguardAttribute::Peers(vec![peer])])?;
        }

        Ok(())
    }

    pub fn remove_peer(&mut self, key: &[u8; KEY_LEN]) -> io::Result<()> {
        self.set(vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(*key),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
        ])])])
    }

    pub fn clear(&mut self) -> io::Result<()> {
        self.set(vec![
            WireguardAttribute::Flags(WireguardDeviceFlags::ReplacePeers),
            WireguardAttribute::PrivateKey([0; KEY_LEN]),
        ])
    }

    pub fn get_state(&mut self) -> io::Result<DeviceState> {
        let attrs = get_body(&[WireguardAttribute::IfIndex(self.index)]);
        let mut attempt = 1;

        loop {
            let mut ret = DeviceState::default();
            let res = self.nl.request_genl(
                self.family,
                WireguardCmd::GetDevice.into(),
                libc::NLM_F_DUMP,
                &attrs,
                |payload| ret.add(payload),
            );

            match res {
                Err(err) if is_interrupted_err(&err) && attempt < MAX_GET_ATTEMPTS => attempt += 1,
                Err(err) => return Err(err),
                Ok(()) => return Ok(ret),
            }
        }
    }

    fn set(&mut self, attrs: Vec<WireguardAttribute>) -> io::Result<()> {
        let attrs = Attributes(attrs);

        let mut body = get_body(&[WireguardAttribute::IfIndex(self.index)]);
        body.extend_from_slice(&get_body(&attrs.0));

        self.nl.request_genl(
            self.family,
            WireguardCmd::SetDevice.into(),
            libc::NLM_F_ACK,
            &body,
            |_| Ok(()),
        )
    }
}

impl DeviceState {
    fn add(&mut self, payload: &[u8]) -> io::Result<()> {
        for attr in parse_attributes(payload)?.0.iter() {
            match attr {
                WireguardAttribute::PublicKey(key) => self.public_key = Some(*key),
                WireguardAttribute::Peers(peers) => peers.iter().for_each(|p| self.add_peer(p)),
                _ => {}
            }
        }

        Ok(())
    }

    fn add_peer(&mut self, peer: &WireguardPeer) {
        let Some(key) = peer.iter().find_map(|attr| match attr {
            WireguardPeerAttribute::PublicKey(key) => Some(*key),
            _ => None,
        }) else {
            return;
        };

        let ret = self.peers.entry(key).or_default();

        for attr in peer.iter() {
            match attr {
                WireguardPeerAttribute::Endpoint(addr) => {
                    ret.endpoint = Some(SocketAddr::new(addr.ip().to_canonical(), addr.port()));
                }
                WireguardPeerAttribute::LastHandshake(t) => {
                    ret.handshake = Some(Duration::new(
                        t.seconds.max(0) as u64,
                        t.nano_seconds.clamp(0, 999_999_999) as u32,
                    ))
                    .filter(|t| !t.is_zero());
                }
                WireguardPeerAttribute::PresharedKey(key) => {
                    ret.preshared_key = Zeroizing::new(*key);
                }
                WireguardPeerAttribute::PersistentKeepalive(n) => ret.keepalive_seconds = *n,
                WireguardPeerAttribute::AllowedIps(ips) => {
                    ret.cidrs.extend(ips.iter().filter_map(parse_allowed_ip));
                }
                WireguardPeerAttribute::RxBytes(n) => ret.rx_bytes = *n,
                WireguardPeerAttribute::TxBytes(n) => ret.tx_bytes = *n,
                _ => {}
            }
        }
    }
}

fn get_clamped_key(key: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut ret = *key;
    ret[0] &= 248;
    ret[31] = (ret[31] & 127) | 64;
    ret
}

fn get_peer_messages(key: &[u8; KEY_LEN], arg: &PeerUpdate) -> Vec<WireguardPeer> {
    let mut chunks = arg
        .cidrs
        .as_deref()
        .unwrap_or_default()
        .chunks(MAX_MESSAGE_CIDRS);

    let mut flags = WireguardPeerFlags::empty();
    if !arg.is_new {
        flags |= WireguardPeerFlags::UpdateOnly;
    }
    if arg.cidrs.is_some() {
        flags |= WireguardPeerFlags::ReplaceAllowedIps;
    }

    let mut attrs = Vec::with_capacity(6);
    attrs.push(WireguardPeerAttribute::PublicKey(*key));
    attrs.push(WireguardPeerAttribute::Flags(flags));
    if let Some(key) = &arg.preshared_key {
        attrs.push(WireguardPeerAttribute::PresharedKey(**key));
    }
    if let Some(endpoint) = arg.endpoint {
        attrs.push(WireguardPeerAttribute::Endpoint(endpoint));
    }
    if let Some(keepalive) = arg.keepalive_seconds {
        attrs.push(WireguardPeerAttribute::PersistentKeepalive(keepalive));
    }
    if let Some(cidrs) = chunks.next() {
        attrs.push(get_allowed_ips(cidrs));
    }

    let mut ret = vec![WireguardPeer(attrs)];
    ret.extend(chunks.map(|cidrs| {
        WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(*key),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::UpdateOnly),
            get_allowed_ips(cidrs),
        ])
    }));

    ret
}

fn get_allowed_ips(cidrs: &[IpNetwork]) -> WireguardPeerAttribute {
    WireguardPeerAttribute::AllowedIps(
        cidrs
            .iter()
            .map(|cidr| {
                WireguardAllowedIp(vec![
                    WireguardAllowedIpAttr::Family(match cidr {
                        IpNetwork::V4(_) => WireguardAddressFamily::Ipv4,
                        IpNetwork::V6(_) => WireguardAddressFamily::Ipv6,
                    }),
                    WireguardAllowedIpAttr::IpAddr(cidr.network()),
                    WireguardAllowedIpAttr::Cidr(cidr.prefix()),
                ])
            })
            .collect(),
    )
}

fn parse_allowed_ip(arg: &WireguardAllowedIp) -> Option<IpNetwork> {
    let addr = arg.iter().find_map(|attr| match attr {
        WireguardAllowedIpAttr::IpAddr(addr) => Some(*addr),
        _ => None,
    })?;
    let prefix = arg.iter().find_map(|attr| match attr {
        WireguardAllowedIpAttr::Cidr(prefix) => Some(*prefix),
        _ => None,
    })?;

    IpNetwork::new(addr, prefix).ok()
}

fn get_body(attrs: &[WireguardAttribute]) -> Zeroizing<Vec<u8>> {
    let mut ret = Zeroizing::new(vec![0u8; attrs.buffer_len()]);
    attrs.emit(&mut ret);
    ret
}

fn parse_attributes(buf: &[u8]) -> io::Result<Attributes> {
    let get_err = |e: &dyn std::fmt::Display| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid WireGuard message: {e}"),
        )
    };

    let mut ret = Attributes(Vec::with_capacity(8));
    for nla in NlasIterator::new(buf) {
        let nla = nla.map_err(|e| get_err(&e))?;
        ret.0
            .push(WireguardAttribute::parse(&nla).map_err(|e| get_err(&e))?);
    }

    Ok(ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    use netlink_packet_wireguard::WireguardTimeSpec;

    #[test]
    fn test_get_clamped_key() {
        let ret = get_clamped_key(&[0xff; KEY_LEN]);
        assert_eq!(ret[0], 0xf8);
        assert_eq!(ret[31], 0x7f);
        assert_eq!(ret[1..31], [0xff; 30]);
        assert_eq!(get_clamped_key(&ret), ret);
        assert_eq!(get_clamped_key(&[0; KEY_LEN])[31], 0x40);
    }

    #[test]
    fn test_get_peer_messages() {
        let cidrs: Vec<IpNetwork> = (0..600u32)
            .map(|i| IpNetwork::new(std::net::Ipv4Addr::from(i << 8).into(), 24).unwrap())
            .collect();
        let get_cidrs = |peer: &WireguardPeer| {
            peer.iter()
                .find_map(|attr| match attr {
                    WireguardPeerAttribute::AllowedIps(ips) => Some(ips.len()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        let get_flags = |peer: &WireguardPeer| {
            peer.iter()
                .find_map(|attr| match attr {
                    WireguardPeerAttribute::Flags(flags) => Some(*flags),
                    _ => None,
                })
                .unwrap()
        };

        let ret = get_peer_messages(
            &[1; KEY_LEN],
            &PeerUpdate {
                is_new: true,
                cidrs: Some(cidrs),
                ..Default::default()
            },
        );
        assert_eq!(
            ret.iter().map(get_cidrs).collect::<Vec<_>>(),
            [256, 256, 88]
        );
        assert_eq!(get_flags(&ret[0]), WireguardPeerFlags::ReplaceAllowedIps);
        assert_eq!(get_flags(&ret[1]), WireguardPeerFlags::UpdateOnly);

        let ret = get_peer_messages(
            &[1; KEY_LEN],
            &PeerUpdate {
                cidrs: Some(Vec::new()),
                ..Default::default()
            },
        );
        assert_eq!(ret.len(), 1);
        assert_eq!(
            get_flags(&ret[0]),
            WireguardPeerFlags::ReplaceAllowedIps | WireguardPeerFlags::UpdateOnly
        );

        let ret = get_peer_messages(&[1; KEY_LEN], &PeerUpdate::default());
        assert_eq!(ret[0].len(), 2);
        assert_eq!(get_flags(&ret[0]), WireguardPeerFlags::UpdateOnly);
    }

    #[test]
    fn test_device_state() {
        let mut state = DeviceState::default();

        let peer = |key: u8, attrs: Vec<WireguardPeerAttribute>| {
            let mut ret = vec![WireguardPeerAttribute::PublicKey([key; KEY_LEN])];
            ret.extend(attrs);
            WireguardPeer(ret)
        };
        let handshake = |seconds: i64| {
            WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                seconds,
                nano_seconds: 5,
            })
        };

        let msgs = [
            vec![
                WireguardAttribute::PrivateKey([3; KEY_LEN]),
                WireguardAttribute::PublicKey([4; KEY_LEN]),
                WireguardAttribute::Peers(vec![peer(
                    1,
                    vec![
                        WireguardPeerAttribute::PresharedKey([5; KEY_LEN]),
                        WireguardPeerAttribute::Endpoint("1.2.3.4:5".parse().unwrap()),
                        WireguardPeerAttribute::PersistentKeepalive(25),
                        handshake(10),
                        WireguardPeerAttribute::RxBytes(6),
                        WireguardPeerAttribute::TxBytes(7),
                        get_allowed_ips(&["10.0.0.0/8".parse().unwrap()]),
                    ],
                )]),
            ],
            vec![WireguardAttribute::Peers(vec![
                peer(1, vec![get_allowed_ips(&["fdee::/64".parse().unwrap()])]),
                peer(
                    2,
                    vec![WireguardPeerAttribute::LastHandshake(
                        WireguardTimeSpec::default(),
                    )],
                ),
            ])],
        ];
        for msg in msgs {
            state.add(&get_body(&msg)).unwrap();
        }

        assert_eq!(state.public_key, Some([4; KEY_LEN]));
        assert_eq!(state.peers.len(), 2);
        assert_eq!(
            state.peers[&[1; KEY_LEN]],
            PeerState {
                preshared_key: Zeroizing::new([5; KEY_LEN]),
                endpoint: Some("1.2.3.4:5".parse().unwrap()),
                keepalive_seconds: 25,
                cidrs: ["10.0.0.0/8", "fdee::/64"]
                    .map(|s| s.parse().unwrap())
                    .into(),
                handshake: Some(Duration::new(10, 5)),
                rx_bytes: 6,
                tx_bytes: 7,
            }
        );
        assert_eq!(state.peers[&[2; KEY_LEN]], PeerState::default());

        assert!(state.add(&[9, 0, 1, 0, 1]).is_err());
    }
}
