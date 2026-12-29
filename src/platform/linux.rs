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
use std::process::Command;
use std::time::Duration;

use ipnetwork::IpNetwork;
use tracing::debug;

use super::command::run_command;
use super::native::Interface;
use super::netlink::Netlink;
use crate::config::DNSConfig;
use crate::errors::{Error, Result};

const DEV_TUN_PATH: &CStr = c"/dev/net/tun";

const RESOLVECTL_ROUTING_DOMAIN_ALL: &str = "~.";
const RESOLVECTL_TIMEOUT: Duration = Duration::from_secs(5);

pub struct OSInterface {
    name: String,
    index: u32,
    nl: Netlink,
}

impl OSInterface {
    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(Error::invalid_argument(format!(
                "Invalid device name: {name}"
            )));
        }

        Ok(())
    }

    pub fn create(name: &str) -> Result<(OwnedFd, OSInterface)> {
        let (fd, name) = create_tun(name)?;

        let ret = OSInterface {
            index: get_index(&name)?,
            name,
            nl: Netlink::new()
                .map_err(|e| Error::platform(format!("Could not open netlink: {e}")))?,
        };

        Ok((fd, ret))
    }

    fn run_resolvectl(&self, cmd: &str, args: &[String]) -> Result<()> {
        run_command(
            Command::new("resolvectl")
                .arg(cmd)
                .arg(&self.name)
                .args(args),
            RESOLVECTL_TIMEOUT,
        )?;

        Ok(())
    }
}

impl Interface for OSInterface {
    fn name(&self) -> &str {
        &self.name
    }

    fn set_up(&mut self, mtu: u32) -> Result<()> {
        self.nl
            .set_link_up(self.index, mtu)
            .map_err(|e| Error::platform(format!("Could not set the TUN device up: {e}")))
    }

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
        self.nl
            .add_addr(self.index, addr)
            .map_err(|e| Error::platform(format!("Could not add the address: {addr}: {e}")))
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        ignore_not_found(self.nl.delete_addr(self.index, addr))
            .map_err(|e| Error::platform(format!("Could not delete the address: {addr}: {e}")))
    }

    fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
        self.nl
            .add_route(self.index, route)
            .map_err(|e| Error::platform(format!("Could not set route: {route}: {e}")))
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        ignore_not_found(self.nl.delete_route(self.index, route))
            .map_err(|e| Error::platform(format!("Could not delete the route: {route}: {e}")))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<()> {
        let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
        let mut domains = dns.search_domains.clone();
        if dns.match_all_domains {
            domains.push(RESOLVECTL_ROUTING_DOMAIN_ALL.to_string());
        }

        self.run_resolvectl("dns", &servers)?;
        self.run_resolvectl("domain", &domains)?;

        let default_route = if dns.match_all_domains { "yes" } else { "no" };
        if let Err(err) = self.run_resolvectl("default-route", &[default_route.to_string()]) {
            debug!("Could not set the resolvectl default-route: {err}");
        }

        Ok(())
    }

    fn unset_dns(&mut self) {
        if let Err(err) = self.run_resolvectl("revert", &[]) {
            debug!("Could not revert the systemd-resolved config: {err}");
        }
    }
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

fn create_tun(name: &str) -> Result<(OwnedFd, String)> {
    OSInterface::validate_name(name)?;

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
