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
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::time::Duration;

use ipnetwork::IpNetwork;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::command::run_command;
use super::native::Interface;
use super::netlink::Netlink;
use crate::config::{DNSConfig, NetworkConfig};
use crate::errors::{Error, Result};

const DEV_TUN_PATH: &CStr = c"/dev/net/tun";

const ROUTE_PATH: &str = "/proc/net/route";
const IPV6_ROUTE_PATH: &str = "/proc/net/ipv6_route";

const RESOLVECTL_ROUTING_DOMAIN_ALL: &str = "~.";
const RESOLVECTL_TIMEOUT: Duration = Duration::from_secs(5);

pub struct OSInterface {
    name: String,
    index: u32,
    nl: Netlink,
    has_dns: bool,
    cancel: CancellationToken,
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

    pub fn create(name: &str, cancel: CancellationToken) -> Result<(OwnedFd, OSInterface)> {
        let (fd, name) = create_tun(name)?;

        let ret = OSInterface {
            index: get_index(&name)?,
            name,
            nl: Netlink::new()
                .map_err(|e| Error::platform(format!("Could not open netlink: {e}")))?,
            has_dns: false,
            cancel,
        };

        Ok((fd, ret))
    }

    fn run_resolvectl(&self, cmd: &str, args: &[String], cancel: &CancellationToken) -> Result<()> {
        run_command(
            Command::new("resolvectl")
                .arg(cmd)
                .arg(&self.name)
                .args(args),
            RESOLVECTL_TIMEOUT,
            cancel,
        )?;

        Ok(())
    }
}

impl Interface for OSInterface {
    fn name(&self) -> &str {
        &self.name
    }

    fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()> {
        self.nl
            .set_link_up(self.index, cfg.mtu)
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
        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not set route: {route}: {e}"))
        };

        match self.nl.add_route(self.index, route) {
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {}
            ret => return ret.map_err(|e| get_err(&e)),
        }

        let devices = get_route_devices(route);
        if devices.is_empty() || devices.contains(&self.name) {
            return Ok(());
        }

        Err(get_err(&format!(
            "It already belongs to the device: {}",
            devices.join(", ")
        )))
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        ignore_not_found(self.nl.delete_route(self.index, route))
            .map_err(|e| Error::platform(format!("Could not delete the route: {route}: {e}")))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>> {
        let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();
        let mut domains = dns.search_domains.clone();
        if dns.match_all_domains {
            domains.push(RESOLVECTL_ROUTING_DOMAIN_ALL.to_string());
        }

        self.run_resolvectl("dns", &servers, &self.cancel)?;
        self.has_dns = true;
        self.run_resolvectl("domain", &domains, &self.cancel)?;

        let default_route = if dns.match_all_domains { "yes" } else { "no" };
        if let Err(err) =
            self.run_resolvectl("default-route", &[default_route.to_string()], &self.cancel)
        {
            debug!("Could not set the resolvectl default-route: {err}");
        }

        Ok(None)
    }

    fn unset_dns(&mut self) -> Result<()> {
        if !self.has_dns {
            return Ok(());
        }

        self.run_resolvectl("revert", &[], &CancellationToken::new())
            .map_err(|e| {
                Error::platform(format!("Could not revert the systemd-resolved config: {e}"))
            })?;
        self.has_dns = false;

        Ok(())
    }
}

// get_route_devices returns the names of the interfaces that have the route.
fn get_route_devices(route: &IpNetwork) -> Vec<String> {
    let path = match route {
        IpNetwork::V4(_) => ROUTE_PATH,
        IpNetwork::V6(_) => IPV6_ROUTE_PATH,
    };

    std::fs::read_to_string(path)
        .map(|s| parse_route_devices(&s, route))
        .unwrap_or_default()
}

fn parse_route_devices(arg: &str, route: &IpNetwork) -> Vec<String> {
    arg.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();

            let (is_equal, name) = match route {
                IpNetwork::V4(route) => {
                    let get_ip = |idx: usize| {
                        u32::from_str_radix(fields.get(idx)?, 16)
                            .ok()
                            .map(|ip| Ipv4Addr::from(ip.to_ne_bytes()))
                    };
                    (
                        get_ip(1)? == route.network() && get_ip(7)? == route.mask(),
                        fields.first()?,
                    )
                }
                IpNetwork::V6(route) => {
                    let ip = u128::from_str_radix(fields.first()?, 16).ok()?;
                    let prefix_len = u8::from_str_radix(fields.get(1)?, 16).ok()?;
                    (
                        Ipv6Addr::from(ip) == route.network() && prefix_len == route.prefix(),
                        fields.last()?,
                    )
                }
            };

            is_equal.then(|| name.to_string())
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_route_devices() {
        let get_hex = |s: &str| {
            let ip: Ipv4Addr = s.parse().unwrap();
            format!("{:08X}", u32::from_ne_bytes(ip.octets()))
        };
        let v4 = [
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
            &format!(
                "eth0\t{}\t00000000\t0001\t0\t0\t0\t{}\t0\t0\t0",
                get_hex("10.1.0.0"),
                get_hex("255.255.0.0")
            ),
            &format!(
                "eth1\t{}\t00000000\t0001\t0\t0\t0\t{}\t0\t0\t0",
                get_hex("10.1.0.0"),
                get_hex("255.255.255.0")
            ),
        ]
        .join("\n");
        let v6 = "fdee0000000000000000000000000000 40 00000000000000000000000000000000 00 \
                  00000000000000000000000000000000 00000400 00000001 00000000 00000001     eth2";

        for (arg, route, ret) in [
            (v4.as_str(), "10.1.0.0/16", vec!["eth0"]),
            (&v4, "10.1.0.0/24", vec!["eth1"]),
            (&v4, "10.2.0.0/16", vec![]),
            (v6, "fdee::/64", vec!["eth2"]),
            (v6, "fdee::/48", vec![]),
        ] {
            assert_eq!(
                parse_route_devices(arg, &route.parse().unwrap()),
                ret,
                "{route}"
            );
        }
    }
}
