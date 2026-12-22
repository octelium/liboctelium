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
use std::net::IpAddr;
use std::os::fd::RawFd;

use tracing::debug;

use crate::errors::{Error, Result};

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
const UTUN_OPT_IFNAME: libc::c_int = 2;

const MAX_UTUN_FD: RawFd = 4096;

// find_utun_fd finds the file descriptor of the utun interface that is
// created by NEPacketTunnelProvider within the current process. The process
// can have multiple utun interfaces (e.g. a stale one while the tunnel is
// being restarted) in which case the one that owns any of the addresses is
// used.
pub fn find_utun_fd(addresses: &[IpAddr]) -> Result<RawFd> {
    let fds = get_utun_fds();

    match fds.as_slice() {
        [] => Err(Error::platform("Could not find the utun file descriptor")),
        [(fd, _)] => Ok(*fd),
        _ => {
            let names = get_interfaces(addresses);
            debug!("Found multiple utun interfaces: {fds:?}. Matching: {names:?}");

            fds.iter()
                .find(|(_, name)| names.contains(name))
                .map(|(fd, _)| *fd)
                .ok_or_else(|| {
                    Error::platform("Could not find the utun interface of the tunnel addresses")
                })
        }
    }
}

fn get_utun_fds() -> Vec<(RawFd, String)> {
    let mut ret = Vec::new();

    let mut ctl_info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (i, c) in UTUN_CONTROL_NAME.iter().enumerate() {
        ctl_info.ctl_name[i] = *c as libc::c_char;
    }

    let max_fd = unsafe { libc::getdtablesize() }.clamp(0, MAX_UTUN_FD);

    for fd in 0..max_fd {
        let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t;

        let res = unsafe {
            libc::getpeername(
                fd,
                &mut addr as *mut libc::sockaddr_ctl as *mut libc::sockaddr,
                &mut addr_len,
            )
        };
        if res != 0 || addr.sc_family as libc::c_int != libc::AF_SYSTEM {
            continue;
        }

        if ctl_info.ctl_id == 0 {
            let res = unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut ctl_info) };
            if res != 0 {
                continue;
            }
        }

        if addr.sc_id == ctl_info.ctl_id {
            ret.push((fd, get_utun_name(fd)));
        }
    }

    ret
}

fn get_utun_name(fd: RawFd) -> String {
    let mut buf = [0u8; libc::IFNAMSIZ];
    let mut len = buf.len() as libc::socklen_t;

    let res = unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if res != 0 {
        return String::new();
    }

    CStr::from_bytes_until_nul(&buf)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn get_interfaces(addresses: &[IpAddr]) -> Vec<String> {
    let mut ret = Vec::new();

    let mut lst: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut lst) } != 0 {
        return ret;
    }

    let mut cur = lst;
    while let Some(ifa) = unsafe { cur.as_ref() } {
        cur = ifa.ifa_next;

        let Some(addr) = (unsafe { ifa.ifa_addr.as_ref() }) else {
            continue;
        };

        let ip = match addr.sa_family as libc::c_int {
            libc::AF_INET => {
                let addr = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                IpAddr::from(addr.sin_addr.s_addr.to_ne_bytes())
            }
            libc::AF_INET6 => {
                let addr = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                IpAddr::from(addr.sin6_addr.s6_addr)
            }
            _ => continue,
        };

        if addresses.contains(&ip) {
            ret.push(
                unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    unsafe { libc::freeifaddrs(lst) };

    ret
}
