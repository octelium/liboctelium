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

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ipnetwork::IpNetwork;
use tracing::{debug, warn};

use super::netlink::Netlink;
use crate::config::{DNSConfig, NetworkConfig};
use crate::errors::{Error, Result};

const DEV_TUN_PATH: &CStr = c"/dev/net/tun";

const RESOLVECTL_ROUTING_DOMAIN_ALL: &str = "~.";
const RESOLVECTL_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVECTL_POLL_INTERVAL: Duration = Duration::from_millis(5);

pub struct LinuxPlatform {
    device_name: String,
    dev: Option<Device>,
}

// Device tracks what is actually applied to the interface so that a config
// that is only partially applied can be completed later.
struct Device {
    name: String,
    index: u32,
    nl: Netlink,
    mtu: u32,
    addresses: Vec<IpNetwork>,
    routes: Vec<IpNetwork>,
    dns: Option<DNSConfig>,
}

impl LinuxPlatform {
    pub fn new(device_name: &str) -> LinuxPlatform {
        LinuxPlatform {
            device_name: device_name.to_string(),
            dev: None,
        }
    }

    pub fn apply(&mut self, cfg: &NetworkConfig) -> Result<Option<OwnedFd>> {
        if let Some(dev) = &mut self.dev {
            dev.apply(cfg)?;
            return Ok(None);
        }

        debug!("Creating TUN device: {} mtu: {}", self.device_name, cfg.mtu);

        // The interface is removed along with its file descriptor on failure.
        let (fd, name) = create_tun(&self.device_name)?;
        if name != self.device_name {
            debug!("Real TUN device name is now: {name}");
        }

        let mut dev = Device {
            index: get_index(&name)?,
            name,
            nl: Netlink::new()
                .map_err(|e| Error::platform(format!("Could not open netlink: {e}")))?,
            mtu: 0,
            addresses: Vec::new(),
            routes: Vec::new(),
            dns: None,
        };
        dev.apply(cfg)?;

        self.dev = Some(dev);

        Ok(Some(fd))
    }

    // reset forgets the interface once it no longer exists.
    pub fn reset(&mut self) {
        if let Some(mut dev) = self.dev.take() {
            dev.unset_dns();
        }
    }
}

impl Device {
    fn apply(&mut self, cfg: &NetworkConfig) -> Result<()> {
        if self.mtu != cfg.mtu {
            debug!("Setting dev up");
            self.nl
                .set_link_up(self.index, cfg.mtu)
                .map_err(|e| Error::platform(format!("Could not set the TUN device up: {e}")))?;
            self.mtu = cfg.mtu;
        }

        for addr in get_diff(&cfg.addresses, &self.addresses) {
            debug!("Adding addr: {addr}");
            self.nl
                .add_addr(self.index, &addr)
                .map_err(|e| Error::platform(format!("Could not add the address: {addr}: {e}")))?;
            self.addresses.push(addr);
        }

        for addr in get_diff(&self.addresses, &cfg.addresses) {
            debug!("Deleting addr: {addr}");
            match self.nl.delete_addr(self.index, &addr) {
                Err(err) if !is_not_found(&err) => {
                    warn!("Could not delete the address: {addr}: {err}")
                }
                _ => self.addresses.retain(|a| *a != addr),
            }
        }

        for route in get_diff(&cfg.routes, &self.routes) {
            debug!("Setting route: {route}");
            self.nl
                .add_route(self.index, &route)
                .map_err(|e| Error::platform(format!("Could not set route: {route}: {e}")))?;
            self.routes.push(route);
        }

        for route in get_diff(&self.routes, &cfg.routes) {
            debug!("Deleting route: {route}");
            match self.nl.delete_route(self.index, &route) {
                Err(err) if !is_not_found(&err) => {
                    warn!("Could not delete the route: {route}: {err}")
                }
                _ => self.routes.retain(|r| *r != route),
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

        let mut servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
        let mut domains = dns.search_domains.clone();
        if dns.match_all_domains {
            domains.push(RESOLVECTL_ROUTING_DOMAIN_ALL.to_string());
        }

        for (cmd, args) in [("dns", &mut servers), ("domain", &mut domains)] {
            if let Err(err) = self.run_resolvectl(cmd, args) {
                warn!("Could not set the {cmd} via systemd-resolved: {err}");
                self.revert_dns();
                return;
            }
        }

        let default_route = if dns.match_all_domains { "yes" } else { "no" };
        if let Err(err) = self.run_resolvectl("default-route", &[default_route.to_string()]) {
            debug!("Could not set the resolvectl default-route: {err}");
        }

        self.dns = Some(dns.clone());
    }

    fn unset_dns(&mut self) {
        if self.dns.take().is_some() {
            self.revert_dns();
        }
    }

    fn revert_dns(&self) {
        if let Err(err) = self.run_resolvectl("revert", &[]) {
            debug!("Could not revert the systemd-resolved config: {err}");
        }
    }

    fn run_resolvectl(&self, cmd: &str, args: &[String]) -> Result<()> {
        run_command(
            Command::new("resolvectl")
                .arg(cmd)
                .arg(&self.name)
                .args(args),
            RESOLVECTL_TIMEOUT,
        )
    }
}

fn get_diff(a: &[IpNetwork], b: &[IpNetwork]) -> Vec<IpNetwork> {
    a.iter().filter(|itm| !b.contains(itm)).copied().collect()
}

fn is_not_found(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ESRCH | libc::ENOENT | libc::EADDRNOTAVAIL | libc::ENODEV)
    )
}

fn run_command(cmd: &mut Command, timeout: Duration) -> Result<()> {
    let name = cmd.get_program().to_string_lossy().into_owned();

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::platform(format!("Could not run {name}: {e}")))?;

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(RESOLVECTL_POLL_INTERVAL),
            res => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::platform(match res {
                    Err(e) => format!("Could not wait for {name}: {e}"),
                    _ => format!("Timed out waiting for {name}"),
                }));
            }
        }
    };

    if status.success() {
        return Ok(());
    }

    let stderr = child
        .stderr
        .take()
        .and_then(|s| io::read_to_string(s).ok())
        .unwrap_or_default();

    Err(Error::platform(format!("{name} failed: {}", stderr.trim())))
}

fn create_tun(name: &str) -> Result<(OwnedFd, String)> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(Error::invalid_argument(format!(
            "Invalid device name: {name}"
        )));
    }

    let fd = unsafe { libc::open(DEV_TUN_PATH.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(Error::platform(format!(
            "Could not open /dev/net/tun: {}",
            io::Error::last_os_error()
        )));
    }

    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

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

fn get_index(name: &str) -> Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| Error::invalid_argument(format!("Invalid device name: {name}")))?;

    let ret = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ret == 0 {
        return Err(Error::platform(format!(
            "Could not find the TUN device: {name}: {}",
            io::Error::last_os_error()
        )));
    }

    Ok(ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_command() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        assert!(run_command(&mut Command::new("true"), TIMEOUT).is_ok());
        assert!(run_command(&mut Command::new("octelium-invalid"), TIMEOUT).is_err());

        let err = run_command(
            Command::new("sh").args(["-c", "echo invalid >&2; exit 1"]),
            TIMEOUT,
        )
        .unwrap_err();
        assert!(err.message().contains("invalid"), "{err}");

        let start = Instant::now();
        let err = run_command(Command::new("sleep").arg("30"), Duration::from_millis(50));
        assert!(err.unwrap_err().message().contains("Timed out"));
        assert!(start.elapsed() < TIMEOUT);
    }
}
