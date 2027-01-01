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

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use base64::Engine;
use ipnetwork::IpNetwork;
use zeroize::Zeroizing;

use crate::errors::{Error, Result};

pub const DEFAULT_MTU: u32 = 1280;
pub const MIN_MTU: u32 = 576;
pub const MAX_MTU: u32 = 1500;
pub const MAX_CONNECTION_MTU: u32 = 9000;
pub const MIN_IPV6_MTU: u32 = 1280;
// The QUICv0 Gateways drop the packets that exceed this MTU.
pub const MAX_QUICV0_MTU: u32 = 1280;

pub const DEFAULT_KEEPALIVE_SECONDS: u16 = 30;

const DNS_SEARCH_DOMAIN_PREFIX: &str = "local.";

pub const MAX_GATEWAYS: usize = 256;
pub const MAX_GATEWAY_ADDRESSES: usize = 32;
pub const MAX_GATEWAY_CIDRS: usize = 1024;
pub const MAX_ADDRESSES: usize = 64;
pub const MAX_DNS_SERVERS: usize = 32;
pub const MAX_DOMAIN_LEN: usize = 253;
pub const MAX_ID_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelMode {
    WireGuard,
    QUICV0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ImplementationMode {
    Default = 0,
    Kernel = 1,
    Tun = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3Mode {
    Both,
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DNSMode {
    Default,
    Disabled,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keepalive {
    Unset,
    Disabled,
    Seconds(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayWireGuard {
    pub public_key: [u8; 32],
    pub port: u16,
    pub keepalive_seconds: u16,
    pub use_preshared_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayQUICV0 {
    pub port: u16,
    pub keepalive_seconds: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub id: String,
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
    pub cidrs: Vec<IpNetwork>,
    pub wireguard: Option<GatewayWireGuard>,
    pub quicv0: Option<GatewayQUICV0>,
}

pub struct Config {
    pub revision: u64,
    pub domain: String,
    pub tunnel_mode: TunnelMode,
    pub implementation_mode: ImplementationMode,
    pub dns_mode: DNSMode,
    pub l3_mode: L3Mode,
    pub mtu: u32,
    pub pref_mtu: u32,
    pub keepalive: Keepalive,
    pub private_key: Option<Zeroizing<[u8; 32]>>,
    pub preshared_key_root: Option<Zeroizing<[u8; 32]>>,
    pub addresses: Vec<IpNetwork>,
    pub cidrs: Vec<IpNetwork>,
    pub gateways: Vec<Gateway>,
    pub dns_servers: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DNSConfig {
    pub servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    pub match_domains: Vec<String>,
    pub match_all_domains: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub addresses: Vec<IpNetwork>,
    pub routes: Vec<IpNetwork>,
    pub dns: Option<DNSConfig>,
    pub mtu: u32,
}

impl NetworkConfig {
    // is_equivalent ignores the order of the addresses and the routes since
    // reconfiguring the network interface because of it disrupts the traffic.
    pub fn is_equivalent(&self, other: &NetworkConfig) -> bool {
        self.mtu == other.mtu
            && self.dns == other.dns
            && is_same_set(&self.addresses, &other.addresses)
            && is_same_set(&self.routes, &other.routes)
    }
}

fn is_same_set(a: &[IpNetwork], b: &[IpNetwork]) -> bool {
    a.iter().all(|itm| b.contains(itm)) && b.iter().all(|itm| a.contains(itm))
}

impl Config {
    pub fn ipv4_supported(&self) -> bool {
        matches!(self.l3_mode, L3Mode::V4 | L3Mode::Both)
    }

    pub fn ipv6_supported(&self) -> bool {
        matches!(self.l3_mode, L3Mode::V6 | L3Mode::Both)
    }

    pub fn is_ip_supported(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.ipv4_supported(),
            IpAddr::V6(_) => self.ipv6_supported(),
        }
    }

    pub fn get_implementation_mode(&self) -> ImplementationMode {
        match self.tunnel_mode {
            TunnelMode::WireGuard => self.implementation_mode,
            TunnelMode::QUICV0 => ImplementationMode::Tun,
        }
    }

    pub fn get_mtu(&self) -> u32 {
        let ret = if self.pref_mtu != 0 {
            self.pref_mtu
        } else if self.mtu != 0 {
            self.mtu
        } else {
            DEFAULT_MTU
        };

        match self.tunnel_mode {
            TunnelMode::WireGuard => ret.min(MAX_MTU),
            TunnelMode::QUICV0 => ret.min(MAX_QUICV0_MTU),
        }
    }

    pub fn get_keepalive_seconds(&self, gw: &GatewayWireGuard) -> Option<u16> {
        match self.keepalive {
            Keepalive::Disabled => None,
            Keepalive::Seconds(ret) => Some(ret),
            Keepalive::Unset if gw.keepalive_seconds != 0 => Some(gw.keepalive_seconds),
            Keepalive::Unset => Some(DEFAULT_KEEPALIVE_SECONDS),
        }
    }

    pub fn is_full_dns(&self) -> bool {
        self.dns_mode == DNSMode::Full
    }

    pub fn get_dns_search_domains(&self) -> Vec<String> {
        vec![format!("{DNS_SEARCH_DOMAIN_PREFIX}{}", self.domain)]
    }

    pub fn get_cluster_dns_servers(&self) -> Vec<IpAddr> {
        self.dns_servers
            .iter()
            .filter(|s| self.is_ip_supported(s))
            .copied()
            .collect()
    }

    pub fn get_gateway_cidrs(&self, gw: &Gateway) -> Vec<IpNetwork> {
        gw.cidrs
            .iter()
            .filter(|cidr| self.is_ip_supported(&cidr.ip()))
            .copied()
            .collect()
    }

    pub fn get_network_config(&self) -> Result<NetworkConfig> {
        let mut ret = NetworkConfig {
            addresses: get_unique(
                self.addresses
                    .iter()
                    .filter(|addr| self.is_ip_supported(&addr.ip()))
                    .copied(),
            ),
            routes: get_unique(
                self.cidrs
                    .iter()
                    .filter(|cidr| self.is_ip_supported(&cidr.ip()))
                    .map(get_masked),
            ),
            dns: None,
            mtu: self.get_mtu(),
        };

        if ret.addresses.is_empty() {
            return Err(Error::invalid_argument(
                "No addresses found for the connection",
            ));
        }

        if ret.mtu < MIN_IPV6_MTU && ret.addresses.iter().any(|addr| addr.is_ipv6()) {
            return Err(Error::invalid_argument(format!(
                "The MTU must be at least {MIN_IPV6_MTU} for IPv6: {}",
                ret.mtu
            )));
        }

        if let Some(route) = ret.routes.iter().find(|route| route.prefix() == 0) {
            return Err(Error::invalid_argument(format!(
                "The Cluster CIDR cannot be a default route: {route}"
            )));
        }

        if self.dns_mode == DNSMode::Disabled {
            return Ok(ret);
        }

        let servers = self.get_cluster_dns_servers();
        if servers.is_empty() {
            if self.is_full_dns() {
                return Err(Error::invalid_argument(
                    "The Cluster has no DNS server that can be used by the connection",
                ));
            }
            return Ok(ret);
        }

        for server in &servers {
            if !ret.routes.iter().any(|route| route.contains(*server)) {
                ret.routes.push(IpNetwork::from(*server));
            }
        }

        ret.dns = Some(DNSConfig {
            servers,
            search_domains: self.get_dns_search_domains(),
            match_domains: if self.is_full_dns() {
                Vec::new()
            } else {
                self.get_dns_search_domains()
            },
            match_all_domains: self.is_full_dns(),
        });

        Ok(ret)
    }
}

impl Gateway {
    pub fn get_wireguard_endpoints(&self) -> Vec<SocketAddr> {
        match &self.wireguard {
            Some(wg) => self.get_endpoints(wg.port),
            None => Vec::new(),
        }
    }

    // get_endpoints skips the addresses that can never be used.
    pub fn get_endpoints(&self, port: u16) -> Vec<SocketAddr> {
        self.addresses
            .iter()
            .map(|addr| addr.to_canonical())
            .filter(|addr| !addr.is_unspecified() && !addr.is_multicast() && !is_broadcast(addr))
            .map(|addr| SocketAddr::new(addr, port))
            .collect()
    }
}

fn is_broadcast(addr: &IpAddr) -> bool {
    matches!(addr, IpAddr::V4(addr) if addr.is_broadcast())
}

fn get_unique(arg: impl Iterator<Item = IpNetwork>) -> Vec<IpNetwork> {
    let mut ret: Vec<IpNetwork> = Vec::new();
    for itm in arg {
        if !ret.contains(&itm) {
            ret.push(itm);
        }
    }

    ret
}

pub fn get_masked(arg: &IpNetwork) -> IpNetwork {
    IpNetwork::new(arg.network(), arg.prefix()).unwrap_or(*arg)
}

pub fn parse_ip(arg: &str) -> Result<IpAddr> {
    IpAddr::from_str(arg.trim())
        .map_err(|_| Error::invalid_argument(format!("Invalid IP address: {arg}")))
}

pub fn parse_prefix(arg: &str) -> Result<IpNetwork> {
    let arg = arg.trim();
    let invalid_err = || Error::invalid_argument(format!("Invalid prefix: {arg}"));

    let (addr, prefix_len) = arg.split_once('/').ok_or_else(invalid_err)?;
    if prefix_len.is_empty()
        || prefix_len.len() > 3
        || !prefix_len.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(invalid_err());
    }

    let addr = IpAddr::from_str(addr).map_err(|_| invalid_err())?;
    let prefix_len: u8 = prefix_len.parse().map_err(|_| invalid_err())?;

    IpNetwork::new(addr, prefix_len).map_err(|_| invalid_err())
}

pub fn parse_dual_stack_prefix(arg: &str, is_v6: bool) -> Result<Option<IpNetwork>> {
    if arg.trim().is_empty() {
        return Ok(None);
    }

    let ret = parse_prefix(arg)?;
    if ret.is_ipv6() != is_v6 {
        return Err(Error::invalid_argument(format!(
            "Invalid prefix family: {arg}"
        )));
    }

    Ok(Some(ret))
}

pub fn parse_wireguard_key(arg: &str) -> Result<[u8; 32]> {
    let invalid_err = || Error::invalid_argument("Invalid WireGuard public key");

    let mut buf = Zeroizing::new([0u8; 48]);
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(arg.trim(), &mut buf[..])
        .map_err(|_| invalid_err())?;
    if n != 32 {
        return Err(invalid_err());
    }

    let mut ret = [0u8; 32];
    ret.copy_from_slice(&buf[..32]);

    Ok(ret)
}

pub fn parse_port(arg: i32) -> Result<u16> {
    match u16::try_from(arg) {
        Ok(ret) if ret != 0 => Ok(ret),
        _ => Err(Error::invalid_argument(format!("Invalid port: {arg}"))),
    }
}

pub fn parse_keepalive_seconds(arg: i32) -> Result<u16> {
    u16::try_from(arg).map_err(|_| Error::invalid_argument(format!("Invalid keepalive: {arg}")))
}

pub fn parse_keepalive(arg: i32) -> Result<Keepalive> {
    match arg {
        0 => Ok(Keepalive::Unset),
        -1 => Ok(Keepalive::Disabled),
        _ => parse_keepalive_seconds(arg).map(Keepalive::Seconds),
    }
}

pub fn parse_mtu(arg: i32, max: u32) -> Result<u32> {
    if arg == 0 {
        return Ok(0);
    }

    match u32::try_from(arg) {
        Ok(ret) if (MIN_MTU..=max).contains(&ret) => Ok(ret),
        _ => Err(Error::invalid_argument(format!(
            "The MTU must be between {MIN_MTU} and {max}"
        ))),
    }
}

pub fn canonicalize_domain(arg: &str) -> Result<String> {
    let invalid_err = || Error::invalid_argument(format!("Invalid Cluster domain: {arg}"));

    let ret = arg.trim().trim_end_matches('.').to_ascii_lowercase();
    if ret.is_empty() {
        return Err(Error::invalid_argument("The Cluster domain is not set"));
    }

    if ret.len() + DNS_SEARCH_DOMAIN_PREFIX.len() > MAX_DOMAIN_LEN
        || !ret.contains('.')
        || IpAddr::from_str(&ret).is_ok()
    {
        return Err(invalid_err());
    }

    for label in ret.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(invalid_err());
        }
    }

    Ok(ret)
}

pub fn validate_hostname(arg: &str) -> Result<String> {
    let ret = arg.trim().trim_end_matches('.');
    if ret.is_empty() {
        return Ok(String::new());
    }

    if ret.len() > MAX_DOMAIN_LEN
        || !ret
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
    {
        return Err(Error::invalid_argument(format!("Invalid hostname: {arg}")));
    }

    Ok(ret.to_ascii_lowercase())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn get_config() -> Config {
        Config {
            revision: 0,
            domain: "example.com".to_string(),
            tunnel_mode: TunnelMode::WireGuard,
            implementation_mode: ImplementationMode::Default,
            dns_mode: DNSMode::Default,
            l3_mode: L3Mode::Both,
            mtu: 0,
            pref_mtu: 0,
            keepalive: Keepalive::Unset,
            private_key: Some(Zeroizing::new([1u8; 32])),
            preshared_key_root: None,
            addresses: vec![
                parse_prefix("10.0.0.5/32").unwrap(),
                parse_prefix("fdee::5/128").unwrap(),
            ],
            cidrs: vec![
                parse_prefix("10.0.0.0/16").unwrap(),
                parse_prefix("fdee::/64").unwrap(),
                parse_prefix("10.0.1.9/16").unwrap(),
            ],
            gateways: vec![Gateway {
                id: "gw-1".to_string(),
                hostname: "gw-1.example.com".to_string(),
                addresses: vec![parse_ip("1.2.3.4").unwrap()],
                cidrs: vec![
                    parse_prefix("10.0.0.0/24").unwrap(),
                    parse_prefix("fdee::/96").unwrap(),
                ],
                wireguard: Some(GatewayWireGuard {
                    public_key: [2u8; 32],
                    port: 51820,
                    keepalive_seconds: 0,
                    use_preshared_key: false,
                }),
                quicv0: None,
            }],
            dns_servers: vec![
                parse_ip("10.0.0.53").unwrap(),
                parse_ip("fdee::53").unwrap(),
            ],
        }
    }

    #[test]
    fn test_parse_prefix() {
        assert_eq!(
            parse_prefix("10.1.2.3/24").unwrap(),
            IpNetwork::new("10.1.2.3".parse().unwrap(), 24).unwrap()
        );
        assert_eq!(parse_prefix(" fdee::1/128 ").unwrap().prefix(), 128);

        for arg in [
            "",
            "10.0.0.1",
            "10.0.0.1/",
            "10.0.0.1/33",
            "fdee::/129",
            "10.0.0/8",
            "a/8",
            "10.0.0.1/+8",
            "10.0.0.1/0008",
        ] {
            assert!(parse_prefix(arg).is_err(), "{arg}");
        }

        assert!(parse_dual_stack_prefix("fdee::/64", false).is_err());
        assert!(parse_dual_stack_prefix("10.0.0.0/8", true).is_err());
        assert_eq!(parse_dual_stack_prefix("", true).unwrap(), None);
    }

    #[test]
    fn test_parse_wireguard_key() {
        let key = [7u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(parse_wireguard_key(&encoded).unwrap(), key);

        assert!(parse_wireguard_key("").is_err());
        assert!(parse_wireguard_key("AAAA").is_err());
        assert!(
            parse_wireguard_key(&base64::engine::general_purpose::STANDARD.encode([1u8; 33]))
                .is_err()
        );
    }

    #[test]
    fn test_canonicalize_domain() {
        assert_eq!(
            canonicalize_domain(" Example.COM. ").unwrap(),
            "example.com"
        );
        for arg in ["", "localhost", "1.2.3.4", "-a.com", "a..com", "a_b.com"] {
            assert!(canonicalize_domain(arg).is_err(), "{arg}");
        }
    }

    #[test]
    fn test_parse_mtu() {
        assert_eq!(parse_mtu(0, MAX_MTU).unwrap(), 0);
        assert_eq!(parse_mtu(1280, MAX_MTU).unwrap(), 1280);
        assert!(parse_mtu(575, MAX_MTU).is_err());
        assert!(parse_mtu(1501, MAX_MTU).is_err());
        assert!(parse_mtu(-1, MAX_MTU).is_err());
    }

    #[test]
    fn test_get_mtu() {
        let mut cfg = get_config();
        assert_eq!(cfg.get_mtu(), DEFAULT_MTU);

        cfg.mtu = 1400;
        assert_eq!(cfg.get_mtu(), 1400);

        cfg.pref_mtu = 1300;
        assert_eq!(cfg.get_mtu(), 1300);

        cfg.pref_mtu = 0;
        cfg.mtu = 9000;
        assert_eq!(cfg.get_mtu(), MAX_MTU);

        cfg.tunnel_mode = TunnelMode::QUICV0;
        assert_eq!(cfg.get_mtu(), MAX_QUICV0_MTU);
    }

    #[test]
    fn test_get_network_config() {
        let mut cfg = get_config();

        let ret = cfg.get_network_config().unwrap();
        assert_eq!(ret.addresses, cfg.addresses);
        assert_eq!(
            ret.routes,
            vec![
                parse_prefix("10.0.0.0/16").unwrap(),
                parse_prefix("fdee::/64").unwrap(),
            ]
        );
        assert_eq!(ret.mtu, DEFAULT_MTU);
        assert_eq!(
            ret.dns,
            Some(DNSConfig {
                servers: cfg.dns_servers.clone(),
                search_domains: vec!["local.example.com".to_string()],
                match_domains: vec!["local.example.com".to_string()],
                match_all_domains: false,
            })
        );

        cfg.dns_mode = DNSMode::Full;
        let ret = cfg.get_network_config().unwrap();
        assert!(ret.dns.as_ref().unwrap().match_all_domains);
        assert!(ret.dns.as_ref().unwrap().match_domains.is_empty());

        cfg.l3_mode = L3Mode::V4;
        let ret = cfg.get_network_config().unwrap();
        assert_eq!(ret.addresses, vec![parse_prefix("10.0.0.5/32").unwrap()]);
        assert_eq!(ret.routes, vec![parse_prefix("10.0.0.0/16").unwrap()]);
        assert_eq!(
            ret.dns.unwrap().servers,
            vec![parse_ip("10.0.0.53").unwrap()]
        );

        cfg.dns_mode = DNSMode::Disabled;
        assert_eq!(cfg.get_network_config().unwrap().dns, None);

        cfg.dns_mode = DNSMode::Default;
        cfg.dns_servers = vec![parse_ip("fdee::53").unwrap()];
        assert_eq!(cfg.get_network_config().unwrap().dns, None);

        cfg.dns_mode = DNSMode::Full;
        assert!(cfg.get_network_config().is_err());
        cfg.dns_mode = DNSMode::Default;

        cfg.addresses = vec![parse_prefix("fdee::5/128").unwrap()];
        assert!(cfg.get_network_config().is_err());
    }

    #[test]
    fn test_get_network_config_validation() {
        let mut cfg = get_config();
        cfg.pref_mtu = 1200;
        assert!(cfg.get_network_config().is_err());

        cfg.l3_mode = L3Mode::V4;
        assert_eq!(cfg.get_network_config().unwrap().mtu, 1200);

        cfg.cidrs = vec![parse_prefix("0.0.0.0/0").unwrap()];
        assert!(cfg.get_network_config().is_err());
    }

    #[test]
    fn test_get_network_config_dns_routes() {
        let mut cfg = get_config();
        cfg.dns_servers = vec![
            parse_ip("10.0.0.53").unwrap(),
            parse_ip("10.9.0.53").unwrap(),
        ];
        assert_eq!(
            cfg.get_network_config().unwrap().routes,
            vec![
                parse_prefix("10.0.0.0/16").unwrap(),
                parse_prefix("fdee::/64").unwrap(),
                parse_prefix("10.9.0.53/32").unwrap(),
            ]
        );
    }

    #[test]
    fn test_is_equivalent() {
        let cfg = get_config().get_network_config().unwrap();

        let mut other = cfg.clone();
        other.addresses.reverse();
        other.routes.reverse();
        assert_ne!(cfg, other);
        assert!(cfg.is_equivalent(&other));

        other.routes[0] = parse_prefix("10.2.0.0/16").unwrap();
        assert!(!cfg.is_equivalent(&other));

        let mut other = cfg.clone();
        other.mtu += 1;
        assert!(!cfg.is_equivalent(&other));

        let mut other = cfg.clone();
        other.addresses[1] = other.addresses[0];
        assert!(!cfg.is_equivalent(&other));
        assert!(!other.is_equivalent(&cfg));
    }

    #[test]
    fn test_get_network_config_duplicates() {
        let mut cfg = get_config();
        let addr = cfg.addresses[0];
        cfg.addresses = vec![addr, addr];
        let cur = cfg.get_network_config().unwrap();
        assert_eq!(cur.addresses, vec![addr]);

        cfg.addresses[1] = parse_prefix("10.0.0.6/32").unwrap();
        let ret = cfg.get_network_config().unwrap();
        assert_eq!(ret.addresses, cfg.addresses);
        assert!(!cur.is_equivalent(&ret));
    }

    #[test]
    fn test_get_gateway_cidrs() {
        let mut cfg = get_config();
        let gw = cfg.gateways[0].clone();
        assert_eq!(cfg.get_gateway_cidrs(&gw).len(), 2);

        cfg.l3_mode = L3Mode::V6;
        assert_eq!(
            cfg.get_gateway_cidrs(&gw),
            vec![parse_prefix("fdee::/96").unwrap()]
        );
    }

    #[test]
    fn test_get_wireguard_endpoints() {
        let mut gw = get_config().gateways[0].clone();
        gw.addresses = [
            "0.0.0.0",
            "1.2.3.4",
            "ff02::1",
            "255.255.255.255",
            "::ffff:255.255.255.255",
            "::ffff:1.2.3.5",
            "fdee::1",
        ]
        .iter()
        .map(|s| parse_ip(s).unwrap())
        .collect();

        let ret: Vec<String> = gw
            .get_wireguard_endpoints()
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(ret, ["1.2.3.4:51820", "1.2.3.5:51820", "[fdee::1]:51820"]);

        gw.wireguard = None;
        assert!(gw.get_wireguard_endpoints().is_empty());
    }

    #[test]
    fn test_get_keepalive_seconds() {
        let mut cfg = get_config();
        let mut wg = cfg.gateways[0].wireguard.clone().unwrap();
        assert_eq!(
            cfg.get_keepalive_seconds(&wg),
            Some(DEFAULT_KEEPALIVE_SECONDS)
        );

        wg.keepalive_seconds = 25;
        assert_eq!(cfg.get_keepalive_seconds(&wg), Some(25));

        cfg.keepalive = Keepalive::Seconds(10);
        assert_eq!(cfg.get_keepalive_seconds(&wg), Some(10));

        cfg.keepalive = Keepalive::Disabled;
        assert_eq!(cfg.get_keepalive_seconds(&wg), None);
    }

    #[test]
    fn test_parse_keepalive() {
        assert_eq!(parse_keepalive(0).unwrap(), Keepalive::Unset);
        assert_eq!(parse_keepalive(-1).unwrap(), Keepalive::Disabled);
        assert_eq!(parse_keepalive(25).unwrap(), Keepalive::Seconds(25));
        assert!(parse_keepalive(-2).is_err());
        assert!(parse_keepalive(65536).is_err());
    }
}
