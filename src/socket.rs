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
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;

use socket2::{Domain, Protocol, Socket, Type};
use tracing::debug;

use crate::errors::{Error, Result};
use crate::host::Host;
use crate::profile::Profile;

// bind_udp creates a dual-stack UDP socket that is excluded from the tunnel
// whenever the host requires so. It falls back to an IPv4-only socket
// whenever IPv6 is unavailable.
pub fn bind_udp(host: &Host, profile: &Profile) -> Result<std::net::UdpSocket> {
    let sock = match do_bind_udp(Domain::IPV6) {
        Ok(sock) => sock,
        Err(err) => {
            debug!("Could not bind a dual-stack UDP socket: {err}. Falling back to IPv4");
            do_bind_udp(Domain::IPV4).map_err(|e| {
                Error::platform(format!(
                    "Could not bind a UDP socket: {e}. The dual-stack socket: {err}"
                ))
            })?
        }
    };

    host.protect_socket(sock.as_raw_fd())?;

    if let Some(size) = profile.udp_buffer_size {
        if let Err(err) = sock.set_recv_buffer_size(size) {
            debug!("Could not set the UDP receive buffer size: {err}");
        }

        if let Err(err) = sock.set_send_buffer_size(size) {
            debug!("Could not set the UDP send buffer size: {err}");
        }
    }

    Ok(sock.into())
}

fn do_bind_udp(domain: Domain) -> io::Result<Socket> {
    let ret = new_udp_socket(domain)?;

    let addr = if domain == Domain::IPV6 {
        ret.set_only_v6(false)?;
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };

    ret.bind(&addr.into())?;

    Ok(ret)
}

pub fn new_udp_socket(domain: Domain) -> io::Result<Socket> {
    let ret = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    ret.set_nonblocking(true)?;
    ret.set_cloexec(true)?;

    Ok(ret)
}

pub fn get_domain(addr: &SocketAddr) -> Domain {
    match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    }
}

// is_segmentation_err returns whether the coalesced datagrams have to be sent
// separately. The ones that exceed the MTU of the network can only be fragmented
// in this case.
pub fn is_segmentation_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)
    )
}

// allow_fragmentation reverts the path MTU discovery options that are set by
// quinn-udp since the MTU of the tunnel does not depend on that of the path.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn allow_fragmentation(sock: &std::net::UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let is_ipv6 = sock.local_addr()?.is_ipv6();

    set_sockopt(
        fd,
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_WANT,
    )?;

    if is_ipv6 {
        set_sockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_WANT,
        )?;
        set_sockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)?;
    }

    Ok(())
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn allow_fragmentation(sock: &std::net::UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let is_ipv6 = sock.local_addr()?.is_ipv6();

    if is_ipv6 {
        return set_sockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0);
    }

    set_sockopt(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 0)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
)))]
pub fn allow_fragmentation(_sock: &std::net::UdpSocket) -> io::Result<()> {
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
))]
fn set_sockopt(fd: i32, level: i32, name: i32, val: i32) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &val as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}
