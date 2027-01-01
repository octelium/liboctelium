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

use std::sync::Arc;

use ipnetwork::IpNetwork;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

#[cfg(target_os = "linux")]
use super::linux::OSInterface;
#[cfg(target_os = "macos")]
use super::macos::OSInterface;
#[cfg(windows)]
use super::windows::OSInterface;
use super::{Handle, NetworkInfo};
use crate::config::{DNSConfig, ImplementationMode, NetworkConfig};
use crate::errors::{Error, Result};

const MAX_DNS_RETRIES: u32 = 3;

// Interface is a tunnel interface of the OS. Deleting an address or a route that
// no longer exists is not an error.
pub trait Interface {
    const HAS_KERNEL: bool = false;

    fn name(&self) -> &str;

    fn check(&mut self, _cfg: &NetworkConfig) -> Result<()> {
        Ok(())
    }

    fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()>;

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()>;

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()>;

    fn add_route(&mut self, route: &IpNetwork) -> Result<()>;

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()>;

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>>;

    fn unset_dns(&mut self) -> Result<()>;

    fn can_retry_dns(&self) -> bool {
        true
    }

    fn is_kernel(&self) -> bool {
        false
    }

    fn refresh(&mut self) -> Result<()> {
        Ok(())
    }

    fn is_up(&self) -> bool {
        true
    }

    fn has_address(&self, _addr: &IpNetwork) -> bool {
        true
    }

    fn has_route(&self, _route: &IpNetwork) -> bool {
        true
    }

    fn has_dns(&self) -> bool {
        true
    }

    fn get_changes(&self) -> Option<Arc<Notify>> {
        None
    }
}

pub struct NativePlatform {
    device_name: String,
    cancel: CancellationToken,
    mode: ImplementationMode,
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
    dns_err: Option<Error>,
    is_dns_stale: bool,
    dns_retries: u32,
}

impl NativePlatform {
    // new returns the platform given the token that interrupts applying the
    // configs. The interface is still cleaned up afterwards.
    pub fn new(device_name: &str, cancel: CancellationToken) -> Result<NativePlatform> {
        OSInterface::validate_name(device_name)?;

        Ok(NativePlatform {
            device_name: device_name.to_string(),
            cancel,
            mode: ImplementationMode::Default,
            dev: None,
        })
    }

    pub fn apply(
        &mut self,
        cfg: &NetworkConfig,
        mode: ImplementationMode,
    ) -> Result<Option<Handle>> {
        if let Some(dev) = &mut self.dev {
            dev.apply(cfg)?;
            return Ok(None);
        }

        debug!(
            "Creating the interface: {} mtu: {} mode: {mode:?}",
            self.device_name, cfg.mtu
        );

        // The interface is removed along with its handle on failure.
        let (handle, iface) = OSInterface::create(&self.device_name, mode, self.cancel.clone())?;
        if iface.name() != self.device_name {
            debug!("The real name of the interface is now: {}", iface.name());
        }

        let mut dev = Device::new(iface);
        dev.apply(cfg)?;

        self.mode = mode;
        self.dev = Some(dev);

        Ok(Some(handle))
    }

    pub fn is_compatible(&self, mode: ImplementationMode) -> bool {
        self.dev
            .as_ref()
            .is_none_or(|dev| dev.is_compatible(self.mode, mode))
    }

    pub fn is_applied(&self, cfg: &NetworkConfig) -> bool {
        self.dev.as_ref().is_some_and(|dev| dev.is_applied(cfg))
    }

    pub fn get_network_info(&self) -> Option<NetworkInfo> {
        self.dev.as_ref().map(|dev| dev.get_network_info())
    }

    pub fn get_err(&self) -> Option<Error> {
        self.dev.as_ref().and_then(|dev| dev.dns_err.clone())
    }

    pub fn get_changes(&self) -> Option<Arc<Notify>> {
        self.dev.as_ref().and_then(|dev| dev.iface.get_changes())
    }

    pub fn sync(&mut self) -> Result<bool> {
        self.dev.as_mut().map_or(Ok(false), |dev| dev.sync())
    }

    // reset forgets the interface once it no longer exists or before it is
    // removed.
    pub fn reset(&mut self) {
        if let Some(mut dev) = self.dev.take()
            && let Err(err) = dev.unset_dns()
        {
            warn!("{err}");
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
            dns_err: None,
            is_dns_stale: false,
            dns_retries: 0,
        }
    }

    fn is_compatible(&self, created: ImplementationMode, mode: ImplementationMode) -> bool {
        is_compatible(T::HAS_KERNEL, self.iface.is_kernel(), created, mode)
    }

    fn should_retry_dns(&self) -> bool {
        self.dns.is_some()
            && self.dns_err.is_some()
            && self.dns_retries < MAX_DNS_RETRIES
            && self.iface.can_retry_dns()
    }

    fn get_network_info(&self) -> NetworkInfo {
        NetworkInfo {
            device_name: self.iface.name().to_string(),
            implementation_mode: if self.iface.is_kernel() {
                ImplementationMode::Kernel
            } else {
                ImplementationMode::Tun
            },
            mtu: self.mtu,
            is_dns_configured: self.dns.is_some(),
        }
    }

    fn is_applied(&self, cfg: &NetworkConfig) -> bool {
        !self.is_dns_stale
            && !self.should_retry_dns()
            && NetworkConfig {
                addresses: self.addresses.clone(),
                routes: self.routes.clone(),
                dns: self.dns.clone(),
                mtu: self.mtu,
            }
            .is_equivalent(cfg)
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        debug!("Deleting addr: {addr}");
        self.iface.delete_address(addr)?;
        self.addresses.retain(|a| a != addr);

        Ok(())
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        debug!("Deleting route: {route}");
        self.iface.delete_route(route)?;
        self.routes.retain(|r| r != route);

        Ok(())
    }

    fn apply(&mut self, cfg: &NetworkConfig) -> Result<()> {
        let mut ret = Ok(());
        let mut added = Ok(());

        self.iface.check(cfg)?;

        if self.mtu != cfg.mtu {
            debug!("Setting dev up");
            self.iface.set_up(cfg)?;
            self.mtu = cfg.mtu;
        }

        for addr in get_diff(&self.addresses, &cfg.addresses) {
            if cfg.addresses.iter().any(|a| a.ip() == addr.ip()) {
                self.delete_address(&addr)?;
            }
        }

        for addr in get_diff(&cfg.addresses, &self.addresses) {
            debug!("Adding addr: {addr}");
            self.iface.add_address(&addr)?;
            self.addresses.push(addr);
        }

        for addr in get_diff(&self.addresses, &cfg.addresses) {
            ret = ret.and(self.delete_address(&addr));
        }

        for route in get_diff(&cfg.routes, &self.routes) {
            debug!("Setting route: {route}");
            match self.iface.add_route(&route) {
                Ok(()) => self.routes.push(route),
                Err(err) => added = added.and(Err(err)),
            }
        }

        for route in get_diff(&self.routes, &cfg.routes) {
            ret = ret.and(self.delete_route(&route));
        }

        added?;

        if self.dns != cfg.dns || self.is_dns_stale {
            self.dns_retries = 0;
            self.dns_err = self.set_dns(cfg.dns.as_ref()).unwrap_or_else(Some);
        } else if self.should_retry_dns() {
            self.dns_retries += 1;
            self.dns_err = self.set_dns(cfg.dns.as_ref()).unwrap_or_else(Some);
        } else if cfg.dns.is_none() {
            self.dns_err = None;
        }

        ret
    }

    // set_dns keeps the current DNS config unset on failure so that it is set
    // again once the next config is applied.
    fn set_dns(&mut self, dns: Option<&DNSConfig>) -> Result<Option<Error>> {
        self.unset_dns()?;

        let Some(dns) = dns else {
            debug!("Ignoring setting DNS");
            return Ok(None);
        };

        debug!("Setting DNS servers: {:?}", dns.servers);

        match self.iface.set_dns(dns) {
            Ok(ret) => {
                self.dns = Some(dns.clone());
                Ok(ret)
            }
            Err(err) => {
                self.is_dns_stale = true;
                if let Err(err) = self.unset_dns() {
                    debug!("{err}");
                }
                Err(Error::new(
                    err.code(),
                    format!("Could not set the DNS: {}", err.message()),
                ))
            }
        }
    }

    fn unset_dns(&mut self) -> Result<()> {
        if self.dns.take().is_some() {
            self.is_dns_stale = true;
        }

        if self.is_dns_stale {
            self.iface.unset_dns()?;
            self.is_dns_stale = false;
        }

        Ok(())
    }

    fn sync(&mut self) -> Result<bool> {
        self.iface.refresh()?;

        let is_up = self.iface.is_up();
        let n = self.addresses.len() + self.routes.len();

        self.addresses.retain(|a| self.iface.has_address(a));
        self.routes.retain(|r| self.iface.has_route(r));

        if !is_up {
            self.mtu = 0;
        }

        let has_dns = self.dns.is_none() || (is_up && self.iface.has_dns());
        if !has_dns {
            self.dns = None;
            self.is_dns_stale = true;
        }

        Ok(!is_up || !has_dns || self.addresses.len() + self.routes.len() != n)
    }
}

fn is_compatible(
    has_kernel: bool,
    is_kernel: bool,
    created: ImplementationMode,
    mode: ImplementationMode,
) -> bool {
    match mode {
        ImplementationMode::Default => {
            !has_kernel || is_kernel || created == ImplementationMode::Default
        }
        ImplementationMode::Kernel => is_kernel,
        ImplementationMode::Tun => !is_kernel,
    }
}

fn get_diff(a: &[IpNetwork], b: &[IpNetwork]) -> Vec<IpNetwork> {
    a.iter().filter(|itm| !b.contains(itm)).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeInterface {
        calls: Vec<String>,
        failing: Vec<String>,
        missing: Vec<String>,
        dns_err: Option<Error>,
        is_dns_final: bool,
    }

    impl FakeInterface {
        fn call(&mut self, arg: String) -> Result<()> {
            if self.failing.contains(&arg) {
                return Err(Error::platform(arg));
            }
            self.calls.push(arg);
            Ok(())
        }

        fn has(&self, arg: &str) -> bool {
            !self.missing.iter().any(|m| m == arg)
        }
    }

    impl Interface for FakeInterface {
        fn name(&self) -> &str {
            "fake0"
        }

        fn check(&mut self, _cfg: &NetworkConfig) -> Result<()> {
            if self.failing.iter().any(|f| f == "check") {
                return Err(Error::unsupported("check"));
            }
            Ok(())
        }

        fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()> {
            self.call(format!("up {}", cfg.mtu))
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

        fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>> {
            self.call(format!("dns {:?}", dns.servers))?;
            Ok(self.dns_err.clone())
        }

        fn unset_dns(&mut self) -> Result<()> {
            self.call("-dns".to_string())
        }

        fn can_retry_dns(&self) -> bool {
            !self.is_dns_final
        }

        fn refresh(&mut self) -> Result<()> {
            if self.failing.iter().any(|f| f == "refresh") {
                return Err(Error::platform("refresh"));
            }
            Ok(())
        }

        fn is_up(&self) -> bool {
            self.has("up")
        }

        fn has_address(&self, addr: &IpNetwork) -> bool {
            self.has(&format!("addr {addr}"))
        }

        fn has_route(&self, route: &IpNetwork) -> bool {
            self.has(&format!("route {route}"))
        }

        fn has_dns(&self) -> bool {
            self.has("dns")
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
                implementation_mode: ImplementationMode::Tun,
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

    #[test]
    fn test_is_compatible() {
        use ImplementationMode::*;

        for (has_kernel, is_kernel, created, mode, ret) in [
            (true, true, Default, Default, true),
            (true, true, Default, Kernel, true),
            (true, true, Kernel, Default, true),
            (true, true, Default, Tun, false),
            (true, false, Default, Default, true),
            (true, false, Default, Tun, true),
            (true, false, Default, Kernel, false),
            (true, false, Tun, Tun, true),
            (true, false, Tun, Default, false),
            (true, false, Tun, Kernel, false),
            (false, false, Default, Default, true),
            (false, false, Default, Tun, true),
            (false, false, Tun, Tun, true),
            (false, false, Tun, Default, true),
        ] {
            assert_eq!(
                is_compatible(has_kernel, is_kernel, created, mode),
                ret,
                "{has_kernel} {is_kernel} {created:?} {mode:?}"
            );
        }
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
        assert!(dev.dns_err.is_some());

        dev.iface.failing.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(std::mem::take(&mut dev.iface.calls), ["dns [10.1.0.53]"]);
        assert!(dev.get_network_info().is_dns_configured);
        assert!(dev.is_applied(&cfg));
        assert!(dev.dns_err.is_none());

        dev.iface.failing = vec![
            "-addr 10.0.0.1/32".to_string(),
            "-route 10.1.0.0/16".to_string(),
        ];
        let cfg = get_config(&["10.0.0.2/32"], &["10.2.0.0/16"], None);
        let err = dev.apply(&cfg).unwrap_err();
        assert_eq!(err.message(), "-addr 10.0.0.1/32");
        assert!(!dev.is_applied(&cfg));
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            ["addr 10.0.0.2/32", "route 10.2.0.0/16", "-dns"]
        );

        dev.iface.failing.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            ["-addr 10.0.0.1/32", "-route 10.1.0.0/16"]
        );
        assert!(dev.is_applied(&cfg));

        let cfg = get_config(
            &["10.0.0.2/32"],
            &["10.3.0.0/16", "10.4.0.0/16"],
            Some("10.3.0.53"),
        );
        dev.iface.failing = vec!["check".to_string()];
        assert!(dev.apply(&cfg).is_err());
        assert!(dev.iface.calls.is_empty());

        dev.iface.failing = vec!["route 10.3.0.0/16".to_string()];
        assert!(dev.apply(&cfg).is_err());
        assert_eq!(
            std::mem::take(&mut dev.iface.calls),
            ["route 10.4.0.0/16", "-route 10.2.0.0/16"]
        );
        assert!(!dev.is_applied(&cfg));

        dev.iface.failing.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(dev.iface.calls, ["route 10.3.0.0/16", "dns [10.3.0.53]"]);
        assert!(dev.is_applied(&cfg));
    }

    #[test]
    fn test_device_dns_failure() {
        let mut dev = Device::new(FakeInterface::default());
        dev.iface.dns_err = Some(Error::platform("degraded"));

        let cfg = get_config(&[], &[], Some("10.1.0.53"));
        for _ in 0..MAX_DNS_RETRIES {
            dev.apply(&cfg).unwrap();
            assert!(!dev.is_applied(&cfg));
            assert!(dev.get_network_info().is_dns_configured);
            assert_eq!(dev.dns_err.as_ref().unwrap().message(), "degraded");
        }
        dev.apply(&cfg).unwrap();
        assert!(dev.is_applied(&cfg));
        assert!(dev.dns_err.is_some());

        dev.iface.calls.clear();
        dev.apply(&cfg).unwrap();
        assert!(dev.iface.calls.is_empty());

        dev.iface.is_dns_final = true;
        let cfg = get_config(&[], &[], Some("10.1.0.54"));
        dev.apply(&cfg).unwrap();
        assert!(dev.is_applied(&cfg));
        assert!(dev.dns_err.is_some());

        dev.iface.failing = vec!["-dns".to_string()];
        dev.iface.calls.clear();
        let cfg = get_config(&[], &[], None);
        dev.apply(&cfg).unwrap();
        assert!(!dev.is_applied(&cfg));
        assert!(!dev.get_network_info().is_dns_configured);
        assert_eq!(dev.dns_err.as_ref().unwrap().message(), "-dns");

        dev.iface.failing.clear();
        dev.apply(&cfg).unwrap();
        assert_eq!(std::mem::take(&mut dev.iface.calls), ["-dns"]);
        assert!(dev.is_applied(&cfg));
        assert!(dev.dns_err.is_none());

        dev.apply(&cfg).unwrap();
        dev.unset_dns().unwrap();
        assert!(dev.iface.calls.is_empty());

        dev.iface.failing = vec!["dns [10.1.0.53]".to_string()];
        dev.apply(&get_config(&[], &[], Some("10.1.0.53"))).unwrap();
        assert!(dev.dns_err.is_some());
        dev.apply(&cfg).unwrap();
        assert!(dev.dns_err.is_none());
    }

    #[test]
    fn test_device_sync() {
        let mut dev = Device::new(FakeInterface::default());
        let cfg = get_config(
            &["10.0.0.1/32", "fdee::1/128"],
            &["10.1.0.0/16", "10.2.0.0/16"],
            Some("10.1.0.53"),
        );
        dev.apply(&cfg).unwrap();
        assert!(!dev.sync().unwrap());
        assert!(dev.is_applied(&cfg));

        dev.iface.failing = vec!["refresh".to_string()];
        dev.iface.missing = vec!["up".to_string()];
        assert!(dev.sync().is_err());
        assert!(dev.is_applied(&cfg));
        dev.iface.failing.clear();

        for (missing, calls) in [
            (vec!["addr fdee::1/128"], vec!["addr fdee::1/128"]),
            (vec!["route 10.1.0.0/16"], vec!["route 10.1.0.0/16"]),
            (vec!["dns"], vec!["-dns", "dns [10.1.0.53]"]),
            (
                vec!["up", "addr 10.0.0.1/32"],
                vec!["up 1280", "addr 10.0.0.1/32", "-dns", "dns [10.1.0.53]"],
            ),
        ] {
            dev.iface.missing = missing.iter().map(|m| m.to_string()).collect();
            dev.iface.calls.clear();
            assert!(dev.sync().unwrap(), "{missing:?}");
            assert!(!dev.is_applied(&cfg));

            dev.iface.missing.clear();
            dev.apply(&cfg).unwrap();
            assert_eq!(dev.iface.calls, calls);
            assert!(dev.is_applied(&cfg));
            assert!(!dev.sync().unwrap());
        }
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

        dev.iface.failing = vec!["-addr 10.0.0.1/24".to_string()];
        dev.iface.calls.clear();
        let cfg = get_config(&["10.0.0.1/32", "fdee::2/128"], &[], None);
        assert!(dev.apply(&cfg).is_err());
        assert!(dev.iface.calls.is_empty());
    }
}
