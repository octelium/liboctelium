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

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ipnetwork::IpNetwork;
use ring::digest;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid,
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
    DNS_SETTING_REGISTRATION_ENABLED, DNS_SETTING_SEARCHLIST, DeleteIpForwardEntry2,
    DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardEntry2, GetIpForwardTable2,
    GetIpInterfaceEntry, GetUnicastIpAddressEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange, SetIpForwardEntry2,
    SetIpInterfaceEntry, SetUnicastIpAddressEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, RouterDiscoveryDisabled,
    SOCKADDR_INET,
};
use windows_sys::core::GUID;

use super::Handle;
use super::native::Interface;
use super::nrpt::{Rule, RuleStore, flush_cache, has_policy_rules};
use crate::config::{DNSConfig, ImplementationMode, NetworkConfig};
use crate::errors::{Error, Result};
use crate::tun::TunHandle;
use crate::windows::{Library, check_err, has_err_code, to_wide};

const INTERFACE_TIMEOUT: Duration = Duration::from_secs(10);
const INTERFACE_POLL_INTERVAL: Duration = Duration::from_millis(20);

const INTERFACE_FAMILY_TIMEOUT: Duration = Duration::from_secs(1);
const INTERFACE_REQUIRED_FAMILY_TIMEOUT: Duration = Duration::from_secs(3);

const IPV6_MIN_MTU: u32 = 1280;

const DNS_ROOT_NAMESPACE: &str = ".";

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

pub struct OSInterface {
    name: String,
    luid: NET_LUID_LH,
    has_ipv4: bool,
    has_ipv6: bool,
    ipv4_state: Option<IPInterfaceState>,
    ipv6_state: Option<IPInterfaceState>,
    rule: Rule,
    has_rule: bool,
    watcher: Option<Watcher>,
    cancel: CancellationToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IPInterfaceState {
    mtu: u32,
    metric: u32,
    is_automatic_metric: bool,
}

impl From<&MIB_IPINTERFACE_ROW> for IPInterfaceState {
    fn from(arg: &MIB_IPINTERFACE_ROW) -> IPInterfaceState {
        IPInterfaceState {
            mtu: arg.NlMtu,
            metric: arg.Metric,
            is_automatic_metric: arg.UseAutomaticMetric,
        }
    }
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

    pub fn create(
        name: &str,
        _mode: ImplementationMode,
        cancel: CancellationToken,
    ) -> Result<(Handle, OSInterface)> {
        OSInterface::validate_name(name)?;

        if let Err(err) = cleanup() {
            warn!("{err}");
        }

        let tun = TunHandle::create(name, &get_guid(&format!("octelium-tun-{name}")))?;
        let luid = tun.get_luid();

        let watcher = Watcher::new(&luid)
            .inspect_err(|e| warn!("Could not watch the TUN device: {e}"))
            .ok();

        let ret = OSInterface {
            name: get_alias(&luid)
                .map_err(|e| Error::platform(format!("Could not get the TUN device name: {e}")))?,
            luid,
            has_ipv4: false,
            has_ipv6: false,
            ipv4_state: None,
            ipv6_state: None,
            rule: Rule::new(RuleStore::new())
                .map_err(|e| Error::platform(format!("Could not create the NRPT rule: {e}")))?,
            has_rule: false,
            watcher,
            cancel,
        };

        Ok((Handle::Tun(tun), ret))
    }

    fn wait_families(&mut self, cfg: &NetworkConfig) -> Result<()> {
        let (needs_ipv4, needs_ipv6) = get_needed_families(cfg);
        let start = Instant::now();

        loop {
            self.has_ipv4 = self.has_ip_interface(AF_INET)?;
            self.has_ipv6 = self.has_ip_interface(AF_INET6)?;

            if self.has_ipv4 && self.has_ipv6 {
                return Ok(());
            }

            let elapsed = start.elapsed();

            if self.has_ipv4 || self.has_ipv6 {
                let is_complete = (self.has_ipv4 || !needs_ipv4) && (self.has_ipv6 || !needs_ipv6);

                if is_complete && elapsed >= INTERFACE_FAMILY_TIMEOUT {
                    return Ok(());
                }
                if elapsed >= INTERFACE_REQUIRED_FAMILY_TIMEOUT {
                    return check_families(
                        (needs_ipv4, needs_ipv6),
                        (self.has_ipv4, self.has_ipv6),
                    );
                }
            }

            if elapsed >= INTERFACE_TIMEOUT {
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

    fn has_ip_interface(&self, family: ADDRESS_FAMILY) -> Result<bool> {
        match self.get_ip_interface(family) {
            Ok(_) => Ok(true),
            Err(err) if is_not_found_err(&err) => Ok(false),
            Err(err) => Err(Error::platform(format!(
                "Could not get the IP interface of the TUN device: {err}"
            ))),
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

    fn set_ip_interface(&self, family: ADDRESS_FAMILY, mtu: u32) -> io::Result<IPInterfaceState> {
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

        check_err(unsafe { SetIpInterfaceEntry(&mut row) })?;

        Ok((&self.get_ip_interface(family)?).into())
    }

    fn has_family(&self, is_ipv4: bool) -> bool {
        if is_ipv4 {
            self.has_ipv4
        } else {
            self.has_ipv6
        }
    }

    fn check_family(&self, arg: &IpNetwork) -> bool {
        let ret = self.has_family(arg.is_ipv4());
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

    fn get_route_device(&self, route: &IpNetwork) -> io::Result<Option<String>> {
        let family = if route.is_ipv4() { AF_INET } else { AF_INET6 };

        for row in get_routes(family)? {
            if is_same_luid(&row.InterfaceLuid, &self.luid)
                || row.Metric != 0
                || !is_prefix(&row, route)
            {
                continue;
            }

            let mut iface = MIB_IPINTERFACE_ROW::default();
            unsafe { InitializeIpInterfaceEntry(&mut iface) };
            iface.Family = family;
            iface.InterfaceLuid = row.InterfaceLuid;

            if check_err(unsafe { GetIpInterfaceEntry(&mut iface) }).is_ok() && iface.Metric == 0 {
                return Ok(Some(
                    get_alias(&row.InterfaceLuid)
                        .unwrap_or_else(|_| row.InterfaceIndex.to_string()),
                ));
            }
        }

        Ok(None)
    }

    fn set_rule(&self, dns: &DNSConfig, servers: &[IpAddr]) -> io::Result<()> {
        let namespaces = get_namespaces(dns);
        if namespaces.is_empty() {
            return Err(io::Error::other("There are no domains to match"));
        }

        if has_policy_rules()? {
            return Err(io::Error::other(
                "The rules are managed by the Group Policy of this machine",
            ));
        }

        self.rule.set(&namespaces, servers)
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

    fn check(&mut self, cfg: &NetworkConfig) -> Result<()> {
        if !self.has_ipv4 && !self.has_ipv6 {
            return Ok(());
        }

        check_families(get_needed_families(cfg), (self.has_ipv4, self.has_ipv6))
    }

    fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()> {
        self.wait_families(cfg)?;

        let set = |is_enabled: bool, family: ADDRESS_FAMILY| {
            is_enabled
                .then(|| self.set_ip_interface(family, cfg.mtu))
                .transpose()
                .map_err(|e| Error::platform(format!("Could not set the TUN device up: {e}")))
        };
        let ipv4_state = set(self.has_ipv4, AF_INET)?;
        let ipv6_state = set(self.has_ipv6, AF_INET6)?;
        self.ipv4_state = ipv4_state;
        self.ipv6_state = ipv6_state;

        if let Err(err) = self.disable_dns_registration() {
            debug!("Could not disable the DNS registration of the TUN device: {err}");
        }

        Ok(())
    }

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
        if !self.check_family(addr) {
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
            .map_err(|_| get_err(&"It already belongs to another device"))?;

        if row.OnLinkPrefixLength == addr.prefix() {
            return Ok(());
        }

        row.OnLinkPrefixLength = addr.prefix();
        check_err(unsafe { SetUnicastIpAddressEntry(&row) }).map_err(|e| get_err(&e))
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        let row = self.get_address(addr);

        ignore_not_found(check_err(unsafe { DeleteUnicastIpAddressEntry(&row) }))
            .map_err(|e| Error::platform(format!("Could not delete the address: {addr}: {e}")))
    }

    fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
        if !self.check_family(route) {
            return Ok(());
        }

        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not set route: {route}: {e}"))
        };

        if let Some(name) = self.get_route_device(route).map_err(|e| get_err(&e))? {
            return Err(get_err(&format!(
                "It already belongs to the device: {name}"
            )));
        }

        let mut row = self.get_route(route);

        match check_err(unsafe { CreateIpForwardEntry2(&row) }) {
            Err(err) if has_err_code(&err, &[ERROR_OBJECT_ALREADY_EXISTS]) => {}
            ret => return ret.map_err(|e| get_err(&e)),
        }

        check_err(unsafe { GetIpForwardEntry2(&mut row) }).map_err(|e| get_err(&e))?;

        if row.Metric == 0 {
            return Ok(());
        }

        row.Metric = 0;
        check_err(unsafe { SetIpForwardEntry2(&row) }).map_err(|e| get_err(&e))
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        let row = self.get_route(route);

        ignore_not_found(check_err(unsafe { DeleteIpForwardEntry2(&row) }))
            .map_err(|e| Error::platform(format!("Could not delete the route: {route}: {e}")))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>> {
        let servers: Vec<IpAddr> = dns
            .servers
            .iter()
            .filter(|s| self.has_family(s.is_ipv4()))
            .copied()
            .collect();
        if servers.is_empty() {
            return Err(Error::platform(
                "The IP versions of all the DNS servers are disabled on this machine",
            ));
        }

        let rule = self.set_rule(dns, &servers);
        self.has_rule = rule.is_ok();

        let iface_servers = if self.has_rule && !dns.match_all_domains {
            &[]
        } else {
            &servers[..]
        };
        let iface = self.set_interface_dns(iface_servers, &dns.search_domains);

        if let Err(err) = flush_cache() {
            debug!("Could not flush the DNS cache: {err}");
        }

        match (rule, iface) {
            (Ok(()), Ok(())) => Ok(None),
            (Ok(()), Err(err)) => Ok(Some(Error::platform(format!(
                "Could not set the DNS search domains of the TUN device: {err}"
            )))),
            (Err(err), Ok(())) => Ok(Some(Error::platform(format!(
                "Could not set the NRPT rule. The DNS servers of the TUN device can be used for all the domains: {err}"
            )))),
            (Err(rule_err), Err(err)) => {
                Err(Error::platform(format!("{err}. The NRPT rule: {rule_err}")))
            }
        }
    }

    fn unset_dns(&mut self) -> Result<()> {
        let rule = self
            .rule
            .delete()
            .map_err(|e| Error::platform(format!("Could not delete the NRPT rule: {e}")));
        let iface = ignore_not_found(self.set_interface_dns(&[], &[])).map_err(|e| {
            Error::platform(format!("Could not unset the DNS of the TUN device: {e}"))
        });

        if let Err(err) = flush_cache() {
            debug!("Could not flush the DNS cache: {err}");
        }

        rule.and(iface)
    }

    fn is_up(&self) -> bool {
        [(self.ipv4_state, AF_INET), (self.ipv6_state, AF_INET6)]
            .into_iter()
            .all(|(state, family)| match self.get_ip_interface(family) {
                Ok(row) => state == Some((&row).into()),
                Err(err) => state.is_none() || !is_not_found_err(&err),
            })
    }

    fn has_address(&self, addr: &IpNetwork) -> bool {
        if !self.has_family(addr.is_ipv4()) {
            return true;
        }

        let mut row = self.get_address(addr);

        match check_err(unsafe { GetUnicastIpAddressEntry(&mut row) }) {
            Ok(()) => row.OnLinkPrefixLength == addr.prefix(),
            Err(err) => !is_not_found_err(&err),
        }
    }

    fn has_route(&self, route: &IpNetwork) -> bool {
        if !self.has_family(route.is_ipv4()) {
            return true;
        }

        let mut row = self.get_route(route);

        match check_err(unsafe { GetIpForwardEntry2(&mut row) }) {
            Ok(()) => row.Metric == 0,
            Err(err) => !is_not_found_err(&err),
        }
    }

    fn has_dns(&self) -> bool {
        !self.has_rule || (self.rule.exists() && !has_policy_rules().unwrap_or(false))
    }

    fn get_changes(&self) -> Option<Arc<Notify>> {
        self.watcher
            .as_ref()
            .map(|watcher| watcher.ctx.changes.clone())
    }
}

struct Watcher {
    handles: Vec<HANDLE>,
    ctx: Arc<WatcherCtx>,
}

struct WatcherCtx {
    luid: NET_LUID_LH,
    changes: Arc<Notify>,
}

unsafe impl Send for Watcher {}
unsafe impl Sync for Watcher {}

impl WatcherCtx {
    unsafe fn notify(ctx: *const c_void, luid: Option<&NET_LUID_LH>) {
        let Some(ctx) = (unsafe { (ctx as *const WatcherCtx).as_ref() }) else {
            return;
        };

        if luid.is_none_or(|luid| is_same_luid(luid, &ctx.luid)) {
            ctx.changes.notify_one();
        }
    }
}

impl Watcher {
    fn new(luid: &NET_LUID_LH) -> io::Result<Watcher> {
        let mut ret = Watcher {
            handles: Vec::new(),
            ctx: Arc::new(WatcherCtx {
                luid: *luid,
                changes: Arc::new(Notify::new()),
            }),
        };
        let ctx = Arc::as_ptr(&ret.ctx) as *const c_void;

        ret.register(|handle| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface_change), ctx, false, handle)
        })?;
        ret.register(|handle| unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address_change), ctx, false, handle)
        })?;
        ret.register(|handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(on_route_change), ctx, false, handle)
        })?;

        Ok(ret)
    }

    fn register(&mut self, f: impl FnOnce(*mut HANDLE) -> u32) -> io::Result<()> {
        let mut handle: HANDLE = std::ptr::null_mut();
        check_err(f(&mut handle))?;
        self.handles.push(handle);

        Ok(())
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            if let Err(err) = check_err(unsafe { CancelMibChangeNotify2(handle) }) {
                warn!("Could not stop watching the TUN device: {err}");
                std::mem::forget(self.ctx.clone());
            }
        }
    }
}

unsafe extern "system" fn on_interface_change(
    ctx: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _typ: MIB_NOTIFICATION_TYPE,
) {
    unsafe { WatcherCtx::notify(ctx, row.as_ref().map(|row| &row.InterfaceLuid)) }
}

unsafe extern "system" fn on_address_change(
    ctx: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    _typ: MIB_NOTIFICATION_TYPE,
) {
    unsafe { WatcherCtx::notify(ctx, row.as_ref().map(|row| &row.InterfaceLuid)) }
}

unsafe extern "system" fn on_route_change(
    ctx: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _typ: MIB_NOTIFICATION_TYPE,
) {
    unsafe { WatcherCtx::notify(ctx, row.as_ref().map(|row| &row.InterfaceLuid)) }
}

pub fn cleanup() -> Result<()> {
    let (n, ret) = RuleStore::new().cleanup();

    if n > 0
        && let Err(err) = flush_cache()
    {
        debug!("Could not flush the DNS cache: {err}");
    }

    ret.map_err(|e| Error::platform(format!("Could not clean up the NRPT rules: {e}")))
}

fn get_needed_families(cfg: &NetworkConfig) -> (bool, bool) {
    (
        cfg.addresses.iter().any(|a| a.is_ipv4()),
        cfg.addresses.iter().any(|a| a.is_ipv6()),
    )
}

fn check_families(needed: (bool, bool), enabled: (bool, bool)) -> Result<()> {
    let name = match (needed.0 && !enabled.0, needed.1 && !enabled.1) {
        (false, false) => return Ok(()),
        (true, false) => "IPv4",
        (false, true) => "IPv6",
        (true, true) => "IP",
    };

    if (needed.0 && enabled.0) || (needed.1 && enabled.1) {
        warn!("{name} is disabled on this machine. Using the other IP version only");
        return Ok(());
    }

    Err(Error::unsupported(format!(
        "{name} is disabled on this machine"
    )))
}

fn get_routes(family: ADDRESS_FAMILY) -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    check_err(unsafe { GetIpForwardTable2(family, &mut table) })?;

    let ret = unsafe {
        let n = (*table).NumEntries as usize;
        std::slice::from_raw_parts((&raw const (*table).Table) as *const MIB_IPFORWARD_ROW2, n)
            .to_vec()
    };
    unsafe { FreeMibTable(table as *const c_void) };

    Ok(ret)
}

fn is_prefix(row: &MIB_IPFORWARD_ROW2, prefix: &IpNetwork) -> bool {
    row.DestinationPrefix.PrefixLength == prefix.prefix()
        && get_ip(&row.DestinationPrefix.Prefix) == Some(prefix.network())
}

fn is_same_luid(a: &NET_LUID_LH, b: &NET_LUID_LH) -> bool {
    unsafe { a.Value == b.Value }
}

fn get_set_interface_dns_settings() -> io::Result<SetInterfaceDnsSettingsFn> {
    static SET_SETTINGS: OnceLock<SetInterfaceDnsSettingsFn> = OnceLock::new();

    if let Some(ret) = SET_SETTINGS.get() {
        return Ok(*ret);
    }

    let ret = unsafe { Library::load_system("iphlpapi.dll")?.get(c"SetInterfaceDnsSettings")? };

    Ok(*SET_SETTINGS.get_or_init(|| ret))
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

fn get_ip(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    match unsafe { addr.si_family } {
        AF_INET => {
            let ip = unsafe { addr.Ipv4.sin_addr.S_un.S_addr };
            Some(Ipv4Addr::from(ip.to_ne_bytes()).into())
        }
        AF_INET6 => Some(Ipv6Addr::from(unsafe { addr.Ipv6.sin6_addr.u.Byte }).into()),
        _ => None,
    }
}

fn is_not_found_err(err: &io::Error) -> bool {
    has_err_code(err, &[ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND])
}

fn ignore_not_found(res: io::Result<()>) -> io::Result<()> {
    match res {
        Err(err) if is_not_found_err(&err) => Ok(()),
        res => res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::errors::Code;

    #[test]
    fn test_validate_name() {
        OSInterface::validate_name("octelium").unwrap();
        OSInterface::validate_name("octelium-abc123").unwrap();
        assert!(OSInterface::validate_name("").is_err());
        assert!(OSInterface::validate_name("octelium%d").is_err());
    }

    #[test]
    fn test_get_guid() {
        let get = |seed: &str| {
            let ret = get_guid(seed);
            (ret.data1, ret.data2, ret.data3, ret.data4)
        };

        assert_eq!(
            get("a"),
            (
                0xca978112,
                0xca1b,
                0xbdca,
                [0xfa, 0xc2, 0x31, 0xb3, 0x9a, 0x23, 0xdc, 0x4d]
            )
        );
        assert_ne!(get("a"), get("b"));
    }

    #[test]
    fn test_check_families() {
        check_families((true, true), (true, true)).unwrap();
        check_families((true, true), (true, false)).unwrap();
        check_families((true, true), (false, true)).unwrap();
        check_families((true, false), (true, false)).unwrap();

        for (needed, enabled) in [
            ((false, true), (true, false)),
            ((true, false), (false, true)),
        ] {
            let err = check_families(needed, enabled).unwrap_err();
            assert_eq!(err.code(), Code::Unsupported, "{err}");
        }
    }

    #[test]
    fn test_get_needed_families() {
        for (addrs, ret) in [
            (&["10.0.0.1/32"][..], (true, false)),
            (&["fdee::1/128"], (false, true)),
            (&["10.0.0.1/32", "fdee::1/128"], (true, true)),
        ] {
            let cfg = NetworkConfig {
                addresses: addrs.iter().map(|a| a.parse().unwrap()).collect(),
                routes: Vec::new(),
                dns: None,
                mtu: 1280,
            };
            assert_eq!(get_needed_families(&cfg), ret);
        }
    }

    #[test]
    fn test_get_routes() {
        let routes = get_routes(AF_INET).unwrap();
        assert!(
            routes
                .iter()
                .any(|row| is_prefix(row, &"127.0.0.0/8".parse().unwrap()))
        );
    }

    #[tokio::test]
    async fn test_watcher() {
        let luid = NET_LUID_LH { Value: 1 };
        let watcher = Watcher::new(&luid).unwrap();
        assert_eq!(watcher.handles.len(), 3);

        let ctx = Arc::as_ptr(&watcher.ctx) as *const c_void;
        let is_changed = async || {
            tokio::time::timeout(Duration::from_millis(50), watcher.ctx.changes.notified())
                .await
                .is_ok()
        };

        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 2 },
            ..Default::default()
        };
        unsafe { on_route_change(ctx, &row, 0) };
        assert!(!is_changed().await);

        row.InterfaceLuid = luid;
        unsafe { on_route_change(ctx, &row, 0) };
        assert!(is_changed().await);
        assert!(!is_changed().await);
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

        for ip in ["10.1.2.3", "fdee::1"] {
            let ip = ip.parse().unwrap();
            assert_eq!(get_ip(&to_sockaddr(&ip)), Some(ip));
        }
        assert_eq!(get_ip(&SOCKADDR_INET::default()), None);
    }

    #[test]
    fn test_ignore_not_found() {
        ignore_not_found(Ok(())).unwrap();
        ignore_not_found(check_err(ERROR_NOT_FOUND)).unwrap();
        assert!(ignore_not_found(check_err(ERROR_OBJECT_ALREADY_EXISTS)).is_err());
    }
}
