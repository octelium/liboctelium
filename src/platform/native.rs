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

use ipnetwork::IpNetwork;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::NetworkInfo;
#[cfg(target_os = "linux")]
use super::linux::OSInterface;
#[cfg(target_os = "macos")]
use super::macos::OSInterface;
#[cfg(windows)]
use super::windows::OSInterface;
use crate::config::{DNSConfig, NetworkConfig};
use crate::errors::Result;
use crate::tun::TunHandle;

// Interface is a TUN interface of the OS. Deleting an address or a route that
// no longer exists is not an error.
pub trait Interface {
    fn name(&self) -> &str;

    fn set_up(&mut self, mtu: u32) -> Result<()>;

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()>;

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()>;

    fn add_route(&mut self, route: &IpNetwork) -> Result<()>;

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()>;

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<()>;

    fn unset_dns(&mut self);
}

pub struct NativePlatform {
    device_name: String,
    cancel: CancellationToken,
    dev: Option<Device<OSInterface>>,
}

// Device tracks what is actually applied to the interface so that a config
// that is only partially applied can be completed later.
struct Device<T> {
    iface: T,
    mtu: u32,
    addresses: Vec<IpNetwork>,
    routes: Vec<IpNetwork>,
    dns: Option<DNSConfig>,
}

impl NativePlatform {
    // new returns the platform given the token that interrupts applying the
    // configs. The interface is still cleaned up afterwards.
    pub fn new(device_name: &str, cancel: CancellationToken) -> Result<NativePlatform> {
        OSInterface::validate_name(device_name)?;

        Ok(NativePlatform {
            device_name: device_name.to_string(),
            cancel,
            dev: None,
        })
    }

    pub fn apply(&mut self, cfg: &NetworkConfig) -> Result<Option<TunHandle>> {
        if let Some(dev) = &mut self.dev {
            dev.apply(cfg)?;
            return Ok(None);
        }

        debug!("Creating TUN device: {} mtu: {}", self.device_name, cfg.mtu);

        // The interface is removed along with its handle on failure.
        let (tun, iface) = OSInterface::create(&self.device_name, self.cancel.clone())?;
        if iface.name() != self.device_name {
            debug!("Real TUN device name is now: {}", iface.name());
        }

        let mut dev = Device::new(iface);
        dev.apply(cfg)?;

        self.dev = Some(dev);

        Ok(Some(tun))
    }

    pub fn is_applied(&self, cfg: &NetworkConfig) -> bool {
        self.dev.as_ref().is_some_and(|dev| dev.is_applied(cfg))
    }

    pub fn get_network_info(&self) -> Option<NetworkInfo> {
        self.dev.as_ref().map(|dev| dev.get_network_info())
    }

    // reset forgets the interface once it no longer exists.
    pub fn reset(&mut self) {
        if let Some(mut dev) = self.dev.take() {
            dev.unset_dns();
        }
    }
}

impl<T: Interface> Device<T> {
    fn new(iface: T) -> Device<T> {
        Device {
            iface,
            mtu: 0,
            addresses: Vec::new(),
            routes: Vec::new(),
            dns: None,
        }
    }

    fn get_network_info(&self) -> NetworkInfo {
        NetworkInfo {
            device_name: self.iface.name().to_string(),
            mtu: self.mtu,
            is_dns_configured: self.dns.is_some(),
        }
    }

    fn is_applied(&self, cfg: &NetworkConfig) -> bool {
        NetworkConfig {
            addresses: self.addresses.clone(),
            routes: self.routes.clone(),
            dns: self.dns.clone(),
            mtu: self.mtu,
        }
        .is_equivalent(cfg)
    }

    fn delete_address(&mut self, addr: &IpNetwork) {
        debug!("Deleting addr: {addr}");
        match self.iface.delete_address(addr) {
            Ok(()) => self.addresses.retain(|a| a != addr),
            Err(err) => warn!("{err}"),
        }
    }

    fn apply(&mut self, cfg: &NetworkConfig) -> Result<()> {
        if self.mtu != cfg.mtu {
            debug!("Setting dev up");
            self.iface.set_up(cfg.mtu)?;
            self.mtu = cfg.mtu;
        }

        for addr in get_diff(&self.addresses, &cfg.addresses) {
            if cfg.addresses.iter().any(|a| a.ip() == addr.ip()) {
                self.delete_address(&addr);
            }
        }

        for addr in get_diff(&cfg.addresses, &self.addresses) {
            debug!("Adding addr: {addr}");
            self.iface.add_address(&addr)?;
            self.addresses.push(addr);
        }

        for addr in get_diff(&self.addresses, &cfg.addresses) {
            self.delete_address(&addr);
        }

        for route in get_diff(&cfg.routes, &self.routes) {
            debug!("Setting route: {route}");
            self.iface.add_route(&route)?;
            self.routes.push(route);
        }

        for route in get_diff(&self.routes, &cfg.routes) {
            debug!("Deleting route: {route}");
            match self.iface.delete_route(&route) {
                Ok(()) => self.routes.retain(|r| *r != route),
                Err(err) => warn!("{err}"),
            }
        }

        if self.dns != cfg.dns {
            self.set_dns(cfg.dns.as_ref());
        }

        Ok(())
    }

    // set_dns keeps the current DNS config unset on failure so that it is set
    // again once the next config is applied.
    fn set_dns(&mut self, dns: Option<&DNSConfig>) {
        self.unset_dns();

        let Some(dns) = dns else {
            debug!("Ignoring setting DNS");
            return;
        };

        debug!("Setting DNS servers: {:?}", dns.servers);

        match self.iface.set_dns(dns) {
            Ok(()) => self.dns = Some(dns.clone()),
            Err(err) => {
                warn!("Could not set the DNS: {err}");
                self.iface.unset_dns();
            }
        }
    }

    fn unset_dns(&mut self) {
        if self.dns.take().is_some() {
            self.iface.unset_dns();
        }
    }
}

fn get_diff(a: &[IpNetwork], b: &[IpNetwork]) -> Vec<IpNetwork> {
    a.iter().filter(|itm| !b.contains(itm)).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::errors::Error;

    #[derive(Default)]
    struct FakeInterface {
        calls: Vec<String>,
        failing: Vec<String>,
    }

    impl FakeInterface {
        fn call(&mut self, arg: String) -> Result<()> {
            if self.failing.contains(&arg) {
                return Err(Error::platform(arg));
            }
            self.calls.push(arg);
            Ok(())
        }
    }

    impl Interface for FakeInterface {
        fn name(&self) -> &str {
            "fake0"
        }

        fn set_up(&mut self, mtu: u32) -> Result<()> {
            self.call(format!("up {mtu}"))
        }

        fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
            self.call(format!("addr {addr}"))
        }

        fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
            self.call(format!("-addr {addr}"))
        }

        fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
            self.call(format!("route {route}"))
        }

        fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
            self.call(format!("-route {route}"))
        }

        fn set_dns(&mut self, dns: &DNSConfig) -> Result<()> {
            self.call(format!("dns {:?}", dns.servers))
        }

        fn unset_dns(&mut self) {
            self.calls.push("-dns".to_string());
        }
    }

    fn get_config(addresses: &[&str], routes: &[&str], dns: Option<&str>) -> NetworkConfig {
        NetworkConfig {
            addresses: addresses.iter().map(|s| s.parse().unwrap()).collect(),
            routes: routes.iter().map(|s| s.parse().unwrap()).collect(),
            dns: dns.map(|s| DNSConfig {
                servers: vec![s.parse().unwrap()],
                search_domains: Vec::new(),
                match_domains: Vec::new(),
                match_all_domains: false,
            }),
            mtu: 1280,
        }
    }

    #[test]
    fn test_device() {
        let mut dev = Device::new(FakeInterface::default());

        let cfg = get_config(&["10.0.0.1/32"], &["10.1.0.0/16"], Some("10.1.0.53"));
        dev.apply(&cfg).unwrap();
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            [
                "up 1280",
                "addr 10.0.0.1/32",
                "route 10.1.0.0/16",
                "dns [10.1.0.53]"
            ]
        );
        assert_eq!(
            dev.get_network_info(),
            NetworkInfo {
                device_name: "fake0".to_string(),
                mtu: 1280,
                is_dns_configured: true,
            }
        );

        dev.apply(&cfg).unwrap();
        assert!(dev.iface.calls.is_empty());

        let cfg = get_config(&["10.0.0.2/32"], &["10.2.0.0/16"], None);
        dev.apply(&cfg).unwrap();
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            [
                "addr 10.0.0.2/32",
                "-addr 10.0.0.1/32",
                "route 10.2.0.0/16",
                "-route 10.1.0.0/16",
                "-dns"
            ]
        );
        assert!(!dev.get_network_info().is_dns_configured);
    }

    // test_device_failure checks that only whatever has failed is applied
    // again.
    #[test]
    fn test_device_failure() {
        let mut dev = Device::new(FakeInterface::default());
        dev.iface.failing = vec![
            "route 10.1.0.0/16".to_string(),
            "dns [10.1.0.53]".to_string(),
        ];

        let cfg = get_config(&["10.0.0.1/32"], &["10.1.0.0/16"], Some("10.1.0.53"));
        assert!(dev.apply(&cfg).is_err());
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            ["up 1280", "addr 10.0.0.1/32"]
        );

        dev.iface.failing.remove(0);
        dev.apply(&cfg).unwrap();
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            ["route 10.1.0.0/16", "-dns"]
        );
        assert!(!dev.get_network_info().is_dns_configured);
        assert!(!dev.is_applied(&cfg));

        dev.iface.failing.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(std::mem::take(&mut dev.iface.calls), ["dns [10.1.0.53]"]);
        assert!(dev.get_network_info().is_dns_configured);
        assert!(dev.is_applied(&cfg));

        dev.iface.failing = vec!["-route 10.1.0.0/16".to_string()];
        let cfg = get_config(&["10.0.0.1/32"], &["10.2.0.0/16"], None);
        dev.apply(&cfg).unwrap();
        assert!(!dev.is_applied(&cfg));

        dev.iface.failing.clear();
        dev.iface.calls.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(dev.iface.calls, ["-route 10.1.0.0/16"]);
        assert!(dev.is_applied(&cfg));
    }

    #[test]
    fn test_device_prefix() {
        let mut dev = Device::new(FakeInterface::default());

        dev.apply(&get_config(&["10.0.0.1/32", "fdee::1/128"], &[], None))
            .unwrap();
        dev.iface.calls.clear();

        let cfg = get_config(&["10.0.0.1/24", "fdee::2/128"], &[], None);
        dev.apply(&cfg).unwrap();
        assert_eq!(
            dev.iface.calls,
            [
                "-addr 10.0.0.1/32",
                "addr 10.0.0.1/24",
                "addr fdee::2/128",
                "-addr fdee::1/128"
            ]
        );
        assert!(dev.is_applied(&cfg));
    }
}
