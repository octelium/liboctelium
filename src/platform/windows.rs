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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ipnetwork::IpNetwork;
use ring::digest;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DNS_SETTING_REGISTRATION_ENABLED,
    DNS_SETTING_SEARCHLIST, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
    GetIpInterfaceEntry, GetUnicastIpAddressEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET,
};
use windows_sys::core::GUID;

use super::native::Interface;
use super::nrpt::{RuleStore, flush_cache, has_policy_rules};
use crate::config::DNSConfig;
use crate::errors::{Error, Result};
use crate::tun::TunHandle;
use crate::windows::{Library, check_err, has_err_code, to_wide};

const INTERFACE_TIMEOUT: Duration = Duration::from_secs(10);
const INTERFACE_POLL_INTERVAL: Duration = Duration::from_millis(20);

const INTERFACE_FAMILY_TIMEOUT: Duration = Duration::from_secs(1);

const IPV6_MIN_MTU: u32 = 1280;

const DNS_ROOT_NAMESPACE: &str = ".";

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

pub struct OSInterface {
    name: String,
    luid: NET_LUID_LH,
    has_ipv4: bool,
    has_ipv6: bool,
    rules: RuleStore,
    rule_id: String,
    cancel: CancellationToken,
}

impl OSInterface {
    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name.contains('%') {
            return Err(Error::invalid_argument(format!(
                "Invalid device name: {name}"
            )));
        }

        Ok(())
    }

    pub fn create(name: &str, cancel: CancellationToken) -> Result<(TunHandle, OSInterface)> {
        OSInterface::validate_name(name)?;

        if let Err(err) = cleanup() {
            warn!("{err}");
        }

        let tun = TunHandle::create(name, &get_guid(&format!("octelium-tun-{name}")))?;
        let luid = tun.get_luid();

        let ret = OSInterface {
            name: get_alias(&luid)
                .map_err(|e| Error::platform(format!("Could not get the TUN device name: {e}")))?,
            luid,
            has_ipv4: false,
            has_ipv6: false,
            rules: RuleStore::new(),
            rule_id: get_rule_id(&get_guid(&format!("octelium-nrpt-{name}"))),
            cancel,
        };

        Ok((tun, ret))
    }

    fn wait_families(&mut self) -> Result<()> {
        let start = Instant::now();

        loop {
            self.has_ipv4 = self.get_ip_interface(AF_INET).is_ok();
            self.has_ipv6 = self.get_ip_interface(AF_INET6).is_ok();

            if self.has_ipv4 && self.has_ipv6 {
                return Ok(());
            }

            if (self.has_ipv4 || self.has_ipv6) && start.elapsed() >= INTERFACE_FAMILY_TIMEOUT {
                debug!(
                    "One of the IP versions is disabled: ipv4: {} ipv6: {}",
                    self.has_ipv4, self.has_ipv6
                );
                return Ok(());
            }

            if start.elapsed() >= INTERFACE_TIMEOUT {
                return Err(Error::platform(
                    "Timed out waiting for the IP interface of the TUN device",
                ));
            }

            if self.cancel.is_cancelled() {
                return Err(Error::platform("Setting the TUN device up is canceled"));
            }

            std::thread::sleep(INTERFACE_POLL_INTERVAL);
        }
    }

    fn get_ip_interface(&self, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
        let mut ret = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut ret) };
        ret.Family = family;
        ret.InterfaceLuid = self.luid;

        check_err(unsafe { GetIpInterfaceEntry(&mut ret) })?;

        Ok(ret)
    }

    fn set_ip_interface(&self, family: ADDRESS_FAMILY, mtu: u32) -> io::Result<()> {
        let mut row = self.get_ip_interface(family)?;

        if family == AF_INET {
            row.SitePrefixLength = 0;
            row.NlMtu = mtu;
        } else {
            row.NlMtu = mtu.max(IPV6_MIN_MTU);
        }

        row.UseAutomaticMetric = false;
        row.Metric = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        row.ManagedAddressConfigurationSupported = false;
        row.OtherStatefulConfigurationSupported = false;
        row.DadTransmits = 0;

        check_err(unsafe { SetIpInterfaceEntry(&mut row) })
    }

    fn has_family(&self, arg: &IpNetwork) -> bool {
        let ret = if arg.is_ipv4() {
            self.has_ipv4
        } else {
            self.has_ipv6
        };

        if !ret {
            warn!("Ignoring {arg} since its IP version is disabled on this machine");
        }

        ret
    }

    fn get_address(&self, addr: &IpNetwork) -> MIB_UNICASTIPADDRESS_ROW {
        let mut ret = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut ret) };
        ret.InterfaceLuid = self.luid;
        ret.Address = to_sockaddr(&addr.ip());
        ret.OnLinkPrefixLength = addr.prefix();
        ret.DadState = IpDadStatePreferred;

        ret
    }

    fn get_route(&self, route: &IpNetwork) -> MIB_IPFORWARD_ROW2 {
        let next_hop = if route.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };

        let mut ret = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut ret) };
        ret.InterfaceLuid = self.luid;
        ret.DestinationPrefix.Prefix = to_sockaddr(&route.network());
        ret.DestinationPrefix.PrefixLength = route.prefix();
        ret.NextHop = to_sockaddr(&next_hop);
        ret.Metric = 0;

        ret
    }

    fn set_rule(&self, dns: &DNSConfig) -> io::Result<()> {
        let namespaces = get_namespaces(dns);
        if namespaces.is_empty() {
            return Err(io::Error::other("There are no domains to match"));
        }

        if has_policy_rules() {
            return Err(io::Error::other(
                "The rules are managed by the Group Policy of this machine",
            ));
        }

        self.rules.set(&self.rule_id, &namespaces, &dns.servers)
    }

    fn set_interface_dns(&self, servers: &[IpAddr], search_domains: &[String]) -> io::Result<()> {
        let set_settings = get_set_interface_dns_settings()?;
        let guid = self.get_interface_guid()?;
        let mut search_list = to_wide(&search_domains.join(","));

        for (is_enabled, is_ipv6) in [(self.has_ipv4, false), (self.has_ipv6, true)] {
            if !is_enabled {
                continue;
            }

            let servers: Vec<String> = servers
                .iter()
                .filter(|s| s.is_ipv6() == is_ipv6)
                .map(|s| s.to_string())
                .collect();
            let mut servers = to_wide(&servers.join(","));

            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: get_dns_flags(DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST, is_ipv6),
                NameServer: servers.as_mut_ptr(),
                SearchList: search_list.as_mut_ptr(),
                ..Default::default()
            };

            check_err(unsafe { set_settings(guid, &settings) })?;
        }

        Ok(())
    }

    fn disable_dns_registration(&self) -> io::Result<()> {
        let set_settings = get_set_interface_dns_settings()?;
        let guid = self.get_interface_guid()?;

        for (is_enabled, is_ipv6) in [(self.has_ipv4, false), (self.has_ipv6, true)] {
            if !is_enabled {
                continue;
            }

            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: get_dns_flags(DNS_SETTING_REGISTRATION_ENABLED, is_ipv6),
                RegistrationEnabled: 0,
                ..Default::default()
            };

            check_err(unsafe { set_settings(guid, &settings) })?;
        }

        Ok(())
    }

    fn get_interface_guid(&self) -> io::Result<GUID> {
        let mut ret = GUID::from_u128(0);
        check_err(unsafe { ConvertInterfaceLuidToGuid(&self.luid, &mut ret) })?;

        Ok(ret)
    }
}

impl Interface for OSInterface {
    fn name(&self) -> &str {
        &self.name
    }

    fn set_up(&mut self, mtu: u32) -> Result<()> {
        self.wait_families()?;

        for (is_enabled, family) in [(self.has_ipv4, AF_INET), (self.has_ipv6, AF_INET6)] {
            if is_enabled {
                self.set_ip_interface(family, mtu).map_err(|e| {
                    Error::platform(format!("Could not set the TUN device up: {e}"))
                })?;
            }
        }

        if let Err(err) = self.disable_dns_registration() {
            debug!("Could not disable the DNS registration of the TUN device: {err}");
        }

        Ok(())
    }

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
        if !self.has_family(addr) {
            return Ok(());
        }

        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not add the address: {addr}: {e}"))
        };

        let mut row = self.get_address(addr);

        match check_err(unsafe { CreateUnicastIpAddressEntry(&row) }) {
            Err(err) if has_err_code(&err, &[ERROR_OBJECT_ALREADY_EXISTS]) => {}
            ret => return ret.map_err(|e| get_err(&e)),
        }

        check_err(unsafe { GetUnicastIpAddressEntry(&mut row) })
            .map_err(|_| get_err(&"It already belongs to another device"))
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        let row = self.get_address(addr);

        ignore_not_found(check_err(unsafe { DeleteUnicastIpAddressEntry(&row) }))
            .map_err(|e| Error::platform(format!("Could not delete the address: {addr}: {e}")))
    }

    fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
        if !self.has_family(route) {
            return Ok(());
        }

        let row = self.get_route(route);

        match check_err(unsafe { CreateIpForwardEntry2(&row) }) {
            Err(err) if has_err_code(&err, &[ERROR_OBJECT_ALREADY_EXISTS]) => Ok(()),
            ret => ret.map_err(|e| Error::platform(format!("Could not set route: {route}: {e}"))),
        }
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        let row = self.get_route(route);

        ignore_not_found(check_err(unsafe { DeleteIpForwardEntry2(&row) }))
            .map_err(|e| Error::platform(format!("Could not delete the route: {route}: {e}")))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<()> {
        let has_rule = match self.set_rule(dns) {
            Ok(()) => true,
            Err(err) => {
                warn!("Could not set the NRPT rule. Using the DNS servers for all domains: {err}");
                false
            }
        };

        let servers = if has_rule && !dns.match_all_domains {
            &[]
        } else {
            &dns.servers[..]
        };

        let ret = self.set_interface_dns(servers, &dns.search_domains);

        if let Err(err) = flush_cache() {
            debug!("Could not flush the DNS cache: {err}");
        }

        match ret {
            Err(err) if has_rule => {
                warn!("Could not set the DNS search domains of the TUN device: {err}");
                Ok(())
            }
            ret => ret.map_err(|e| {
                Error::platform(format!("Could not set the DNS of the TUN device: {e}"))
            }),
        }
    }

    fn unset_dns(&mut self) {
        if let Err(err) = self.rules.delete(&self.rule_id) {
            warn!("Could not delete the NRPT rule: {err}");
        }

        if let Err(err) = self.set_interface_dns(&[], &[]) {
            debug!("Could not unset the DNS of the TUN device: {err}");
        }

        if let Err(err) = flush_cache() {
            debug!("Could not flush the DNS cache: {err}");
        }
    }
}

pub fn cleanup() -> Result<()> {
    let n = RuleStore::new()
        .cleanup()
        .map_err(|e| Error::platform(format!("Could not clean up the NRPT rules: {e}")))?;

    if n > 0
        && let Err(err) = flush_cache()
    {
        debug!("Could not flush the DNS cache: {err}");
    }

    Ok(())
}

fn get_set_interface_dns_settings() -> io::Result<SetInterfaceDnsSettingsFn> {
    unsafe { Library::load_system("iphlpapi.dll")?.get(c"SetInterfaceDnsSettings") }
}

fn get_dns_flags(flags: u32, is_ipv6: bool) -> u64 {
    if is_ipv6 {
        return (flags | DNS_SETTING_IPV6) as u64;
    }

    flags as u64
}

fn get_namespaces(dns: &DNSConfig) -> Vec<String> {
    if dns.match_all_domains {
        return vec![DNS_ROOT_NAMESPACE.to_string()];
    }

    dns.match_domains.iter().map(|d| format!(".{d}")).collect()
}

fn get_guid(seed: &str) -> GUID {
    let hash = digest::digest(&digest::SHA256, seed.as_bytes());

    let mut ret = [0u8; 16];
    ret.copy_from_slice(&hash.as_ref()[..16]);

    GUID::from_u128(u128::from_be_bytes(ret))
}

fn get_rule_id(guid: &GUID) -> String {
    let d = &guid.data4;

    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

fn get_alias(luid: &NET_LUID_LH) -> io::Result<String> {
    let mut buf = [0u16; IF_MAX_STRING_SIZE as usize + 1];
    check_err(unsafe { ConvertInterfaceLuidToAlias(luid, buf.as_mut_ptr(), buf.len()) })?;

    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());

    Ok(String::from_utf16_lossy(&buf[..len]))
}

fn to_sockaddr(ip: &IpAddr) -> SOCKADDR_INET {
    let mut ret = SOCKADDR_INET::default();

    match ip {
        IpAddr::V4(ip) => {
            ret.Ipv4.sin_family = AF_INET;
            ret.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            ret.Ipv6.sin6_family = AF_INET6;
            ret.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }

    ret
}

fn ignore_not_found(res: io::Result<()>) -> io::Result<()> {
    match res {
        Err(err) if has_err_code(&err, &[ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND]) => Ok(()),
        res => res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_name() {
        OSInterface::validate_name("octelium").unwrap();
        OSInterface::validate_name("octelium-abc123").unwrap();
        assert!(OSInterface::validate_name("").is_err());
        assert!(OSInterface::validate_name("octelium%d").is_err());
    }

    #[test]
    fn test_guid() {
        let get_id = |seed: &str| get_rule_id(&get_guid(seed));

        assert_eq!(get_id("a"), "{ca978112-ca1b-bdca-fac2-31b39a23dc4d}");
        assert_eq!(get_id("a"), get_id("a"));
        assert_ne!(get_id("a"), get_id("b"));
    }

    #[test]
    fn test_get_namespaces() {
        let mut dns = DNSConfig {
            servers: vec!["10.100.0.53".parse().unwrap()],
            search_domains: vec!["local.example.com".to_string()],
            match_domains: vec!["local.example.com".to_string()],
            match_all_domains: false,
        };
        assert_eq!(get_namespaces(&dns), [".local.example.com"]);

        dns.match_all_domains = true;
        assert_eq!(get_namespaces(&dns), ["."]);

        dns.match_all_domains = false;
        dns.match_domains.clear();
        assert!(get_namespaces(&dns).is_empty());
    }

    #[test]
    fn test_to_sockaddr() {
        let ret = to_sockaddr(&"10.1.2.3".parse().unwrap());
        unsafe {
            assert_eq!(ret.si_family, AF_INET);
            assert_eq!(ret.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(), [10, 1, 2, 3]);
        }

        let ip: Ipv6Addr = "fdee::1".parse().unwrap();
        let ret = to_sockaddr(&ip.into());
        unsafe {
            assert_eq!(ret.si_family, AF_INET6);
            assert_eq!(ret.Ipv6.sin6_addr.u.Byte, ip.octets());
        }
    }

    #[test]
    fn test_ignore_not_found() {
        ignore_not_found(Ok(())).unwrap();
        ignore_not_found(check_err(ERROR_NOT_FOUND)).unwrap();
        assert!(ignore_not_found(check_err(ERROR_OBJECT_ALREADY_EXISTS)).is_err());
    }
}
