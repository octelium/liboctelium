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
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;

use ipnetwork::IpNetwork;
use tracing::{debug, warn};

use super::netlink::Netlink;
use crate::config::{DNSConfig, NetworkConfig};
use crate::errors::{Error, Result};

const DEV_TUN_PATH: &CStr = c"/dev/net/tun";

const RESOLVECTL_ROUTING_DOMAIN_ALL: &str = "~.";

pub struct LinuxPlatform {
    device_name: String,
    index: u32,
    nl: Option<Netlink>,
    cur: Option<NetworkConfig>,
    is_dns_set: bool,
}

impl LinuxPlatform {
    pub fn new(device_name: &str) -> LinuxPlatform {
        LinuxPlatform {
            device_name: device_name.to_string(),
            index: 0,
            nl: None,
            cur: None,
            is_dns_set: false,
        }
    }

    pub fn apply(&mut self, cfg: &NetworkConfig) -> Result<Option<OwnedFd>> {
        let mut ret = None;

        if self.index == 0 {
            debug!("Creating TUN device: {} mtu: {}", self.device_name, cfg.mtu);

            let (fd, name) = create_tun(&self.device_name)?;
            if name != self.device_name {
                debug!("Real TUN device name is now: {name}");
                self.device_name = name;
            }

            self.index = get_index(&self.device_name)?;
            self.nl = Some(
                Netlink::new()
                    .map_err(|e| Error::platform(format!("Could not open netlink: {e}")))?,
            );

            ret = Some(fd);
        }

        let index = self.index;
        let cur = self.cur.take();
        let nl = self
            .nl
            .as_mut()
            .ok_or_else(|| Error::internal("Netlink is not initialized"))?;

        if cur.as_ref().is_none_or(|c| c.mtu != cfg.mtu) {
            debug!("Setting dev up");
            nl.set_link_up(index, cfg.mtu)
                .map_err(|e| Error::platform(format!("Could not set the TUN device up: {e}")))?;
        }

        let cur_addrs = cur.as_ref().map(|c| c.addresses.as_slice()).unwrap_or(&[]);
        for addr in get_diff(&cfg.addresses, cur_addrs) {
            debug!("Adding addr: {addr}");
            nl.add_addr(index, &addr)
                .map_err(|e| Error::platform(format!("Could not add the address: {addr}: {e}")))?;
        }

        for addr in get_diff(cur_addrs, &cfg.addresses) {
            debug!("Deleting addr: {addr}");
            if let Err(err) = nl.delete_addr(index, &addr) {
                debug!("Could not delete the address: {addr}: {err}");
            }
        }

        let cur_routes = cur.as_ref().map(|c| c.routes.as_slice()).unwrap_or(&[]);
        for route in get_diff(&cfg.routes, cur_routes) {
            debug!("Setting route: {route}");
            nl.add_route(index, &route)
                .map_err(|e| Error::platform(format!("Could not set route: {route}: {e}")))?;
        }

        for route in get_diff(cur_routes, &cfg.routes) {
            debug!("Deleting route: {route}");
            if let Err(err) = nl.delete_route(index, &route) {
                debug!("Could not delete the route: {route}: {err}");
            }
        }

        if cur.as_ref().is_none_or(|c| c.dns != cfg.dns) {
            self.set_dns(cfg.dns.as_ref());
        }

        self.cur = Some(cfg.clone());

        Ok(ret)
    }

    fn set_dns(&mut self, dns: Option<&DNSConfig>) {
        if self.is_dns_set {
            self.unset_dns();
        }

        let Some(dns) = dns else {
            debug!("Ignoring setting DNS");
            return;
        };

        let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
        let mut domains = dns.search_domains.clone();
        if dns.match_all_domains {
            domains.push(RESOLVECTL_ROUTING_DOMAIN_ALL.to_string());
        }

        debug!("Setting DNS servers: {servers:?}");

        let mut dns_args = vec!["dns".to_string(), self.device_name.clone()];
        dns_args.extend(servers);

        if let Err(err) = run_resolvectl(&dns_args) {
            warn!("Could not set DNS via systemd-resolved: {err}");
            return;
        }

        self.is_dns_set = true;

        let mut domain_args = vec!["domain".to_string(), self.device_name.clone()];
        domain_args.extend(domains);

        if let Err(err) = run_resolvectl(&domain_args) {
            warn!("Could not set the DNS domains via systemd-resolved: {err}");
            self.unset_dns();
            return;
        }

        if dns.match_all_domains {
            let args = [
                "default-route".to_string(),
                self.device_name.clone(),
                "yes".to_string(),
            ];
            if let Err(err) = run_resolvectl(&args) {
                debug!("Could not set the resolvectl default-route: {err}");
            }
        }
    }

    fn unset_dns(&mut self) {
        if !self.is_dns_set {
            return;
        }

        self.is_dns_set = false;

        let args = ["revert".to_string(), self.device_name.clone()];
        if let Err(err) = run_resolvectl(&args) {
            debug!("Could not revert the systemd-resolved config: {err}");
        }
    }

    pub fn close(&mut self) {
        self.unset_dns();
        self.nl = None;
        self.cur = None;
        self.index = 0;
    }
}

fn get_diff(a: &[IpNetwork], b: &[IpNetwork]) -> Vec<IpNetwork> {
    a.iter().filter(|itm| !b.contains(itm)).copied().collect()
}

fn run_resolvectl(args: &[String]) -> Result<()> {
    let out = Command::new("resolvectl")
        .args(args)
        .output()
        .map_err(|e| Error::platform(format!("Could not run resolvectl: {e}")))?;

    if !out.status.success() {
        return Err(Error::platform(format!(
            "resolvectl failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    Ok(())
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
            std::io::Error::last_os_error()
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
            std::io::Error::last_os_error()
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
            std::io::Error::last_os_error()
        )));
    }

    Ok(ret)
}
