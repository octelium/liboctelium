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
#[cfg(target_os = "macos")]
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
#[cfg(target_os = "macos")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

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
        [] => Err(Error::platform(
            "The TUN file descriptor is not set and there is no utun interface",
        )),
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

// is_utun returns whether the file descriptor is a utun interface as opposed to
// another datagram socket that carries the IP packets as they are.
pub fn is_utun(fd: RawFd) -> bool {
    get_ctl_id(fd).is_some() && !get_utun_name(fd).is_empty()
}

// create_utun creates a utun interface. The OS chooses its unit if it is not
// set.
#[cfg(target_os = "macos")]
pub fn create_utun(unit: Option<u32>) -> Result<(OwnedFd, String)> {
    let get_err = |msg: &str| Error::platform(format!("{msg}: {}", io::Error::last_os_error()));

    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(get_err("Could not open the utun control socket"));
    }

    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(get_err("Could not set the utun control socket"));
    }

    let mut ctl_info = get_utun_ctl_info();
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut ctl_info) } != 0 {
        return Err(get_err("Could not find the utun control"));
    }

    let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
    addr.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as libc::c_uchar;
    addr.sc_family = libc::AF_SYSTEM as libc::c_uchar;
    addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
    addr.sc_id = ctl_info.ctl_id;
    addr.sc_unit = unit.map(|unit| unit + 1).unwrap_or(0);

    let res = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if res != 0 {
        return Err(get_err("Could not create TUN dev"));
    }

    let name = get_utun_name(fd.as_raw_fd());
    if name.is_empty() {
        return Err(Error::platform("Could not find the name of the TUN device"));
    }

    Ok((fd, name))
}

fn get_utun_ctl_info() -> libc::ctl_info {
    let mut ret: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (i, c) in UTUN_CONTROL_NAME.iter().enumerate() {
        ret.ctl_name[i] = *c as libc::c_char;
    }

    ret
}

fn get_utun_fds() -> Vec<(RawFd, String)> {
    let mut ret = Vec::new();

    let mut ctl_info = get_utun_ctl_info();

    let max_fd = unsafe { libc::getdtablesize() }.clamp(0, MAX_UTUN_FD);

    for fd in 0..max_fd {
        let Some(id) = get_ctl_id(fd) else {
            continue;
        };

        if ctl_info.ctl_id == 0 {
            let res = unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut ctl_info) };
            if res != 0 {
                continue;
            }
        }

        if id == ctl_info.ctl_id {
            ret.push((fd, get_utun_name(fd)));
        }
    }

    ret
}

// get_ctl_id returns the ID of the kernel control that the socket is connected
// to.
fn get_ctl_id(fd: RawFd) -> Option<u32> {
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
        return None;
    }

    Some(addr.sc_id)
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn test_is_utun() {
        let (a, _b) = UnixDatagram::pair().unwrap();
        assert!(!is_utun(a.as_raw_fd()));
        assert!(!is_utun(-1));
        assert_eq!(get_ctl_id(a.as_raw_fd()), None);
    }
}
