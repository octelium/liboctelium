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

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnetwork::IpNetwork;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::Handle;
use super::command::run_command;
use super::native::Interface;
use super::netlink::{LinkStats, Monitor, Netlink};
use super::owner::Owner;
use super::resolvconf::{self, RESOLV_CONF_PATH, ResolvConf};
use crate::config::{DNSConfig, ImplementationMode, NetworkConfig};
use crate::errors::{Error, Result};
use crate::host::lock;
use crate::stats::Counters;

const DEV_TUN_PATH: &CStr = c"/dev/net/tun";
const DEV_TUN_MAJOR: u32 = 10;
const DEV_TUN_MINOR: u32 = 200;

const SYSCTL_NET_PATH: &str = "/proc/sys/net";

const WIREGUARD_FAMILY: &str = "wireguard";

const RESOLVECTL_ROUTING_DOMAIN_ALL: &str = "~.";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

const INOTIFY_EVENT_LEN: usize = std::mem::size_of::<libc::inotify_event>();
const INOTIFY_BUF_SIZE: usize = 4096;

static ACTIVE_LINKS: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

pub struct OSInterface {
    name: String,
    index: u32,
    mtu: u32,
    has_ipv6: bool,
    nl: Mutex<Netlink>,
    has_resolved_dns: bool,
    resolv_conf: ResolvConf,
    resolv_conf_watcher: Option<Watcher>,
    _watcher: Option<Watcher>,
    changes: Arc<Notify>,
    link: Option<KernelLink>,
    cancel: CancellationToken,
}

#[derive(Clone)]
pub struct KernelHandle {
    index: u32,
    removed: CancellationToken,
}

struct KernelLink {
    index: u32,
}

struct Watcher {
    task: JoinHandle<()>,
}

impl From<LinkStats> for Counters {
    fn from(arg: LinkStats) -> Counters {
        Counters {
            tx_packets: arg.tx_packets,
            tx_bytes: arg.tx_bytes,
            rx_packets: arg.rx_packets,
            rx_bytes: arg.rx_bytes,
            tx_dropped_packets: arg.tx_dropped,
            rx_dropped_packets: arg.rx_dropped,
        }
    }
}

impl KernelHandle {
    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn set_removed(&self) {
        self.removed.cancel();
    }

    pub async fn wait_removed(&self) {
        self.removed.cancelled().await
    }

    pub fn get_stats(&self) -> io::Result<LinkStats> {
        Ok(Netlink::new()?.get_link(self.index)?.stats)
    }
}

impl KernelLink {
    fn create(name: &str) -> io::Result<KernelLink> {
        let marker = Owner::current()?.get_marker();
        let mut nl = Netlink::new()?;

        nl.create_wireguard_link(name)?;
        let ret = KernelLink {
            index: get_index(name)?,
        };
        lock(&ACTIVE_LINKS).insert(ret.index);

        nl.set_link_alias(ret.index, &marker)?;
        Netlink::new_generic()?.get_family_id(WIREGUARD_FAMILY)?;

        Ok(ret)
    }
}

impl Drop for KernelLink {
    fn drop(&mut self) {
        let ret = Netlink::new().and_then(|mut nl| nl.delete_link(self.index));
        if let Err(err) = ignore_not_found(ret) {
            warn!("Could not delete the WireGuard interface: {err}");
        }

        lock(&ACTIVE_LINKS).remove(&self.index);
    }
}

impl Watcher {
    fn new_link(
        index: u32,
        changes: Arc<Notify>,
        removed: CancellationToken,
    ) -> io::Result<Watcher> {
        let monitor = Monitor::new()?;

        Ok(Watcher {
            task: tokio::spawn(async move {
                let mut buf = Vec::new();

                loop {
                    let is_changed = match monitor.recv(&mut buf).await {
                        Ok(Some(ret)) => {
                            let mut ret = ret.iter().filter(|c| c.index == index).peekable();
                            let is_changed = ret.peek().is_some();
                            if ret.any(|c| c.is_link_deleted) {
                                removed.cancel();
                            }
                            is_changed
                        }
                        Ok(None) => true,
                        Err(err) => {
                            warn!("Could not watch the interface: {err}");
                            return;
                        }
                    };

                    if is_changed {
                        changes.notify_one();
                    }
                }
            }),
        })
    }

    fn new_file(path: &Path, changes: Arc<Notify>) -> io::Result<Watcher> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let dir = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())?;
        let name = name.as_encoded_bytes().to_vec();

        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_DELETE;
        if unsafe { libc::inotify_add_watch(fd.as_raw_fd(), dir.as_ptr(), mask) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd = AsyncFd::with_interest(fd, Interest::READABLE)?;

        Ok(Watcher {
            task: tokio::spawn(async move {
                let mut buf = [0u8; INOTIFY_BUF_SIZE];

                loop {
                    let Ok(mut guard) = fd.readable().await else {
                        return;
                    };

                    match guard.try_io(|fd| read(fd.get_ref(), &mut buf)) {
                        Ok(Ok(n)) if has_file_event(&buf[..n], &name) => changes.notify_one(),
                        Ok(Ok(_)) | Err(_) => {}
                        Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {}
                        Ok(Err(err)) => {
                            warn!("Could not watch {RESOLV_CONF_PATH}: {err}");
                            return;
                        }
                    }
                }
            }),
        })
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl OSInterface {
    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('%') {
            return Err(Error::invalid_argument(format!(
                "Invalid device name: {name}"
            )));
        }

        Ok(())
    }

    pub fn create(
        name: &str,
        mode: ImplementationMode,
        cancel: CancellationToken,
    ) -> Result<(Handle, OSInterface)> {
        OSInterface::validate_name(name)?;

        if let Err(err) = cleanup() {
            warn!("{err}");
        }

        let link = create_kernel_link(name, mode)?;
        let (name, tun) = match &link {
            Some(_) => (name.to_string(), None),
            None => {
                let (fd, name) = create_tun(name)?;
                (name, Some(fd))
            }
        };

        let index = match &link {
            Some(link) => link.index,
            None => get_index(&name).map_err(|e| {
                Error::platform(format!("Could not find the TUN device: {name}: {e}"))
            })?,
        };

        let changes = Arc::new(Notify::new());
        let removed = CancellationToken::new();

        let watcher = Watcher::new_link(index, changes.clone(), removed.clone())
            .inspect_err(|e| warn!("Could not watch the interface: {e}"))
            .ok();

        let ret = OSInterface {
            index,
            name,
            mtu: 0,
            has_ipv6: true,
            nl: Mutex::new(
                Netlink::new()
                    .map_err(|e| Error::platform(format!("Could not open netlink: {e}")))?,
            ),
            has_resolved_dns: false,
            resolv_conf: ResolvConf::new(),
            resolv_conf_watcher: None,
            _watcher: watcher,
            changes,
            link,
            cancel,
        };

        let handle = match tun {
            Some(fd) => Handle::Tun(fd),
            None => Handle::Kernel(KernelHandle { index, removed }),
        };

        Ok((handle, ret))
    }

    fn check_family(&self, arg: &IpNetwork) -> bool {
        let ret = arg.is_ipv4() || self.has_ipv6;
        if !ret {
            debug!("Ignoring {arg} since IPv6 is disabled on this machine");
        }

        ret
    }

    fn run_resolvectl(&self, cmd: &str, args: &[String], cancel: &CancellationToken) -> Result<()> {
        run_command(
            Command::new("resolvectl")
                .arg(cmd)
                .arg(&self.name)
                .args(args),
            COMMAND_TIMEOUT,
            cancel,
        )?;

        Ok(())
    }

    fn set_resolved_dns(&mut self, dns: &DNSConfig) -> Result<()> {
        let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
        let mut domains = dns.search_domains.clone();
        if dns.match_all_domains {
            domains.push(RESOLVECTL_ROUTING_DOMAIN_ALL.to_string());
        }

        self.has_resolved_dns = true;
        self.run_resolvectl("dns", &servers, &self.cancel)?;
        self.run_resolvectl("domain", &domains, &self.cancel)?;

        let default_route = if dns.match_all_domains { "yes" } else { "no" };
        if let Err(err) =
            self.run_resolvectl("default-route", &[default_route.to_string()], &self.cancel)
        {
            debug!("Could not set the resolvectl default-route: {err}");
        }

        Ok(())
    }

    fn unset_resolved_dns(&mut self) -> Result<()> {
        if !self.has_resolved_dns {
            return Ok(());
        }

        let is_removed = lock(&self.nl)
            .get_link(self.index)
            .is_err_and(|e| e.raw_os_error() == Some(libc::ENODEV));

        if !is_removed {
            self.run_resolvectl("revert", &[], &CancellationToken::new())
                .map_err(|e| {
                    Error::platform(format!("Could not revert the systemd-resolved config: {e}"))
                })?;
        }
        self.has_resolved_dns = false;

        Ok(())
    }

    fn set_resolv_conf(&mut self, dns: &DNSConfig) -> Result<()> {
        self.resolv_conf
            .set(dns)
            .map_err(|e| Error::platform(format!("Could not set {RESOLV_CONF_PATH}: {e}")))?;

        self.resolv_conf_watcher =
            Watcher::new_file(Path::new(RESOLV_CONF_PATH), self.changes.clone())
                .inspect_err(|e| warn!("Could not watch {RESOLV_CONF_PATH}: {e}"))
                .ok();

        Ok(())
    }
}

impl Interface for OSInterface {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_kernel(&self) -> bool {
        self.link.is_some()
    }

    fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()> {
        self.has_ipv6 = is_ipv6_enabled(Path::new(SYSCTL_NET_PATH), &self.name);

        if !self.has_ipv6 && cfg.addresses.iter().any(|a| a.is_ipv6()) {
            if cfg.addresses.iter().all(|a| a.is_ipv6()) {
                return Err(Error::unsupported("IPv6 is disabled on this machine"));
            }
            warn!("IPv6 is disabled on this machine. Using IPv4 only");
        }

        lock(&self.nl)
            .set_link_up(self.index, cfg.mtu)
            .map_err(|e| Error::platform(format!("Could not set the interface up: {e}")))?;
        self.mtu = cfg.mtu;

        Ok(())
    }

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
        if !self.check_family(addr) {
            return Ok(());
        }

        lock(&self.nl)
            .add_addr(self.index, addr)
            .map_err(|e| Error::platform(format!("Could not add the address: {addr}: {e}")))
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        if !self.check_family(addr) {
            return Ok(());
        }

        ignore_not_found(lock(&self.nl).delete_addr(self.index, addr))
            .map_err(|e| Error::platform(format!("Could not delete the address: {addr}: {e}")))
    }

    fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
        if !self.check_family(route) {
            return Ok(());
        }

        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not set route: {route}: {e}"))
        };

        let mut nl = lock(&self.nl);

        match nl.add_route(self.index, route) {
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
            ret => return ret.map_err(|e| get_err(&e)),
        }

        let routes = nl.get_routes(route).map_err(|e| get_err(&e))?;
        if routes.is_empty() || routes.iter().any(|r| r.index == self.index) {
            return Ok(());
        }

        let devices: Vec<String> = routes
            .iter()
            .map(|r| {
                nl.get_link(r.index)
                    .map(|link| link.name)
                    .unwrap_or_else(|_| r.index.to_string())
            })
            .collect();

        Err(get_err(&format!(
            "It already belongs to the device: {}",
            devices.join(", ")
        )))
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        if !self.check_family(route) {
            return Ok(());
        }

        ignore_not_found(lock(&self.nl).delete_route(self.index, route))
            .map_err(|e| Error::platform(format!("Could not delete the route: {route}: {e}")))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>> {
        let mut dns = dns.clone();
        dns.servers.retain(|s| s.is_ipv4() || self.has_ipv6);

        if is_resolved_active(&self.cancel) {
            match self.set_resolved_dns(&dns) {
                Ok(()) => return Ok(None),
                Err(err) => debug!("Could not set the DNS via systemd-resolved: {err}"),
            }
            if let Err(err) = self.unset_resolved_dns() {
                debug!("{err}");
            }
        }

        if self.cancel.is_cancelled() {
            return Err(Error::platform("Setting the DNS is canceled"));
        }

        warn!("systemd-resolved is not available. Using {RESOLV_CONF_PATH} for all the domains");
        self.set_resolv_conf(&dns)?;

        Ok(None)
    }

    fn unset_dns(&mut self) -> Result<()> {
        self.resolv_conf_watcher = None;

        let ret = self
            .resolv_conf
            .unset()
            .map_err(|e| Error::platform(format!("Could not restore {RESOLV_CONF_PATH}: {e}")));

        self.unset_resolved_dns().and(ret)
    }

    fn is_up(&self) -> bool {
        lock(&self.nl)
            .get_link(self.index)
            .map_or(true, |link| link.is_up && link.mtu == self.mtu)
    }

    fn has_address(&self, addr: &IpNetwork) -> bool {
        !self.check_family(addr)
            || lock(&self.nl)
                .get_addrs(self.index)
                .map_or(true, |addrs| addrs.contains(addr))
    }

    fn has_route(&self, route: &IpNetwork) -> bool {
        !self.check_family(route)
            || lock(&self.nl)
                .get_routes(route)
                .map_or(true, |routes| routes.iter().any(|r| r.index == self.index))
    }

    fn has_dns(&self) -> bool {
        !self.resolv_conf.is_active() || self.resolv_conf.is_set()
    }

    fn get_changes(&self) -> Option<Arc<Notify>> {
        Some(self.changes.clone())
    }
}

fn create_kernel_link(name: &str, mode: ImplementationMode) -> Result<Option<KernelLink>> {
    if mode == ImplementationMode::Tun {
        return Ok(None);
    }

    check_kernel_link(name, mode, KernelLink::create(name))
}

fn check_kernel_link<T>(
    name: &str,
    mode: ImplementationMode,
    arg: io::Result<T>,
) -> Result<Option<T>> {
    match arg {
        Ok(ret) => Ok(Some(ret)),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Err(Error::platform(format!(
            "The interface: {name} already exists"
        ))),
        Err(err) if mode == ImplementationMode::Kernel => Err(Error::platform(format!(
            "The WireGuard implementation of the kernel is not available: {err}"
        ))),
        Err(err) => {
            warn!(
                "The WireGuard implementation of the kernel is not available: {err}. Using a TUN device"
            );
            Ok(None)
        }
    }
}

pub fn cleanup() -> Result<()> {
    let links = cleanup_links()
        .map_err(|e| Error::platform(format!("Could not clean up the interfaces: {e}")));
    let resolv_conf = resolvconf::cleanup()
        .map_err(|e| Error::platform(format!("Could not restore {RESOLV_CONF_PATH}: {e}")));

    links.and(resolv_conf)
}

fn cleanup_links() -> io::Result<()> {
    let mut nl = Netlink::new()?;
    let mut ret = Ok(());

    for link in nl.get_links()? {
        let Some(owner) = Owner::parse(&link.alias).filter(|_| link.is_wireguard) else {
            continue;
        };

        let is_active = if Owner::current().is_ok_and(|cur| cur == owner) {
            lock(&ACTIVE_LINKS).contains(&link.index)
        } else {
            owner.is_running()
        };
        if is_active {
            continue;
        }

        debug!("Deleting the stale interface: {}", link.name);
        if let Err(err) = ignore_not_found(nl.delete_link(link.index)) {
            ret = Err(err);
        }
    }

    ret
}

fn is_resolved_active(cancel: &CancellationToken) -> bool {
    run_command(
        Command::new("systemctl").args(["is-active", "--quiet", "systemd-resolved"]),
        COMMAND_TIMEOUT,
        cancel,
    )
    .is_ok()
}

fn is_ipv6_enabled(path: &Path, name: &str) -> bool {
    match std::fs::read_to_string(path.join("ipv6/conf").join(name).join("disable_ipv6")) {
        Ok(ret) => ret.trim() != "1",
        Err(_) => !path.exists() || path.join("ipv6").exists(),
    }
}

fn read(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::read(
            fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(n as usize)
}

fn has_file_event(mut buf: &[u8], name: &[u8]) -> bool {
    while buf.len() >= INOTIFY_EVENT_LEN {
        let ev = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const libc::inotify_event) };
        let end = INOTIFY_EVENT_LEN + ev.len as usize;
        let cur = buf.get(INOTIFY_EVENT_LEN..end).unwrap_or_default();

        if ev.mask & libc::IN_Q_OVERFLOW != 0 || cur.split(|c| *c == 0).next() == Some(name) {
            return true;
        }

        buf = buf.get(end..).unwrap_or_default();
    }

    false
}

fn ignore_not_found(res: io::Result<()>) -> io::Result<()> {
    match res {
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ESRCH | libc::ENOENT | libc::EADDRNOTAVAIL | libc::ENODEV)
            ) =>
        {
            Ok(())
        }
        res => res,
    }
}

fn open_dev_tun() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::open(DEV_TUN_PATH.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn create_dev_tun() -> io::Result<()> {
    debug!("Creating /dev/net/tun");

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create("/dev/net")?;

    let dev = libc::makedev(DEV_TUN_MAJOR, DEV_TUN_MINOR);
    if unsafe { libc::mknod(DEV_TUN_PATH.as_ptr(), libc::S_IFCHR | 0o600, dev) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn create_tun(name: &str) -> Result<(OwnedFd, String)> {
    let fd = open_dev_tun()
        .or_else(|err| match err.raw_os_error() {
            Some(libc::ENOENT) => create_dev_tun().and_then(|_| open_dev_tun()),
            _ => Err(err),
        })
        .map_err(|e| Error::platform(format!("Could not open /dev/net/tun: {e}")))?;

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, c) in name.bytes().enumerate() {
        ifr.ifr_name[i] = c as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut ifr) } < 0 {
        return Err(Error::platform(format!(
            "Could not create TUN dev: {}",
            io::Error::last_os_error()
        )));
    }

    let name = unsafe { CStr::from_ptr(ifr.ifr_name.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    Ok((fd, name))
}

fn get_index(name: &str) -> io::Result<u32> {
    let name = std::ffi::CString::new(name)?;

    let ret = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ret == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::errors::Code;

    #[test]
    fn test_validate_name() {
        for (name, is_valid) in [
            ("octelium", true),
            ("octelium-abc123", true),
            ("octelium-abc1234", false),
            ("octelium%d", false),
            ("", false),
        ] {
            assert_eq!(OSInterface::validate_name(name).is_ok(), is_valid, "{name}");
        }
    }

    #[test]
    fn test_check_kernel_link() {
        use ImplementationMode::{Default, Kernel};

        let check = |mode, err: Option<i32>| {
            let arg = err.map_or(Ok(1), |err| Err(io::Error::from_raw_os_error(err)));
            check_kernel_link("octelium", mode, arg)
        };

        for mode in [Default, Kernel] {
            assert_eq!(check(mode, None).unwrap(), Some(1));
            assert_eq!(
                check(mode, Some(libc::EEXIST)).unwrap_err().code(),
                Code::Platform
            );
        }
        for err in [libc::EOPNOTSUPP, libc::EPERM] {
            assert_eq!(check(Default, Some(err)).unwrap(), None);
            assert_eq!(check(Kernel, Some(err)).unwrap_err().code(), Code::Platform);
        }
    }

    #[test]
    fn test_is_ipv6_enabled() {
        let dir = std::env::temp_dir().join(format!("liboctelium-sysctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(is_ipv6_enabled(&dir, "octelium"));

        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_ipv6_enabled(&dir, "octelium"));

        std::fs::create_dir_all(dir.join("ipv6/conf/octelium")).unwrap();
        assert!(is_ipv6_enabled(&dir, "octelium"));

        for (val, ret) in [("0\n", true), ("1\n", false)] {
            std::fs::write(dir.join("ipv6/conf/octelium/disable_ipv6"), val).unwrap();
            assert_eq!(is_ipv6_enabled(&dir, "octelium"), ret);
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn test_file_watcher() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        let dir = std::env::temp_dir().join(format!("liboctelium-watcher-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");

        let changes = Arc::new(Notify::new());
        let _watcher = Watcher::new_file(&path, changes.clone()).unwrap();

        std::fs::write(dir.join("resolv.conf.tmp"), "a").unwrap();
        let ret = tokio::time::timeout(Duration::from_millis(100), changes.notified()).await;
        assert!(ret.is_err());

        let actions: [fn(&Path, &Path) -> io::Result<()>; 3] = [
            |path, _| std::fs::write(path, "b"),
            |path, tmp| std::fs::rename(tmp, path),
            |path, _| std::fs::remove_file(path),
        ];
        for f in actions {
            f(&path, &dir.join("resolv.conf.tmp")).unwrap();
            tokio::time::timeout(TIMEOUT, changes.notified())
                .await
                .unwrap();
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
