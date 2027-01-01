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
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

use socket2::{Domain, Protocol, Socket, Type};
use tracing::debug;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock;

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

    host.protect_socket(get_raw_socket(&sock))?;

    #[cfg(windows)]
    if let Err(err) = ignore_icmp_errs(&sock) {
        debug!("Could not ignore the ICMP errors of the UDP socket: {err}");
    }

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
    #[cfg(unix)]
    ret.set_cloexec(true)?;

    Ok(ret)
}

#[cfg(unix)]
pub fn get_raw_socket(sock: &Socket) -> isize {
    sock.as_raw_fd() as isize
}

#[cfg(windows)]
pub fn get_raw_socket(sock: &Socket) -> isize {
    sock.as_raw_socket() as isize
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
#[cfg(unix)]
pub fn is_segmentation_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)
    )
}

#[cfg(windows)]
pub fn is_segmentation_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(WinSock::WSAEINVAL | WinSock::WSAEMSGSIZE | WinSock::WSAEOPNOTSUPP)
    )
}

#[cfg(windows)]
pub fn is_gso_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(WinSock::WSAEINVAL | WinSock::WSAEOPNOTSUPP)
    )
}

#[cfg(not(windows))]
pub fn is_gso_err(_err: &io::Error) -> bool {
    false
}

pub fn is_transient_recv_err(err: &io::Error) -> bool {
    #[cfg(windows)]
    if matches!(
        err.raw_os_error(),
        Some(WinSock::WSAEMSGSIZE | WinSock::WSAENETRESET)
    ) {
        return true;
    }

    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

// is_dead_err returns whether the socket has been invalidated by the OS (e.g.
// after the device has been suspended).
#[cfg(unix)]
pub fn is_dead_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EPIPE | libc::ENOTCONN | libc::EBADF | libc::ENOTSOCK)
    )
}

#[cfg(windows)]
pub fn is_dead_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            WinSock::WSAESHUTDOWN | WinSock::WSAENOTCONN | WinSock::WSAEBADF | WinSock::WSAENOTSOCK
        )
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

#[cfg(windows)]
pub fn allow_fragmentation(sock: &std::net::UdpSocket) -> io::Result<()> {
    let is_ipv6 = sock.local_addr()?.is_ipv6();

    set_sockopt(sock, WinSock::IPPROTO_IP, WinSock::IP_DONTFRAGMENT, 0)?;

    if is_ipv6 {
        set_sockopt(sock, WinSock::IPPROTO_IPV6, WinSock::IPV6_DONTFRAG, 0)?;
    }

    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    windows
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

#[cfg(windows)]
fn set_sockopt(sock: &impl AsRawSocket, level: i32, name: i32, val: i32) -> io::Result<()> {
    let ret = unsafe {
        WinSock::setsockopt(
            sock.as_raw_socket() as WinSock::SOCKET,
            level,
            name,
            &val as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(windows)]
fn ignore_icmp_errs(sock: &impl AsRawSocket) -> io::Result<()> {
    for code in [WinSock::SIO_UDP_CONNRESET, WinSock::SIO_UDP_NETRESET] {
        let val = 0u32;
        let mut n = 0u32;

        let ret = unsafe {
            WinSock::WSAIoctl(
                sock.as_raw_socket() as WinSock::SOCKET,
                code,
                &val as *const u32 as *const std::ffi::c_void,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use crate::host::tests::new_host;

    #[test]
    fn test_is_transient_recv_err() {
        for (kind, ret) in [
            (io::ErrorKind::ConnectionRefused, true),
            (io::ErrorKind::ConnectionReset, true),
            (io::ErrorKind::HostUnreachable, true),
            (io::ErrorKind::NetworkUnreachable, true),
            (io::ErrorKind::Interrupted, true),
            (io::ErrorKind::NotConnected, false),
            (io::ErrorKind::BrokenPipe, false),
        ] {
            assert_eq!(is_transient_recv_err(&kind.into()), ret, "{kind}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_errs() {
        for (code, is_transient, is_gso) in [
            (WinSock::WSAEMSGSIZE, true, false),
            (WinSock::WSAECONNRESET, true, false),
            (WinSock::WSAENETRESET, true, false),
            (WinSock::WSAENOTSOCK, false, false),
            (WinSock::WSAEINVAL, false, true),
            (WinSock::WSAEOPNOTSUPP, false, true),
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert_eq!(is_transient_recv_err(&err), is_transient, "{err}");
            assert_eq!(is_gso_err(&err), is_gso, "{err}");
        }
    }

    #[tokio::test]
    async fn test_bind_udp() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        let sock = bind_udp(&new_host(), &Profile::get()).unwrap();
        allow_fragmentation(&sock).unwrap();
        let port = sock.local_addr().unwrap().port();
        let is_ipv6 = sock.local_addr().unwrap().is_ipv6();
        let sock = tokio::net::UdpSocket::from_std(sock).unwrap();

        let get_addr = |port: u16| {
            let ip = Ipv4Addr::LOCALHOST;
            if is_ipv6 {
                SocketAddr::from((ip.to_ipv6_mapped(), port))
            } else {
                SocketAddr::from((ip, port))
            }
        };

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        sock.send_to(b"x", get_addr(closed_port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        peer.send_to(b"hello", ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, src) = tokio::time::timeout(TIMEOUT, sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");

        sock.send_to(b"world", src).await.unwrap();
        let n = tokio::time::timeout(TIMEOUT, peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"world");
    }
}
