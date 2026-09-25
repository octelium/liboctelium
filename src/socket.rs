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
use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;

use gotatun::udp::socket::{UdpSocket, UdpSocketFactory};
use gotatun::udp::{UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tracing::debug;

use crate::errors::{Error, Result};
use crate::host::Host;
use crate::profile::Profile;

// bind_udp creates a dual-stack UDP socket that is excluded from the tunnel
// whenever the host requires so. It falls back to an IPv4-only socket
// whenever IPv6 is unavailable.
pub fn bind_udp(host: &Host, profile: &Profile) -> Result<std::net::UdpSocket> {
    let sock = match new_udp_socket(Domain::IPV6) {
        Ok(sock) => {
            sock.set_only_v6(false).map_err(|e| {
                Error::platform(format!("Could not create a dual-stack UDP socket: {e}"))
            })?;
            (sock, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
        }
        Err(err) => {
            debug!("Could not create an IPv6 UDP socket: {err}. Falling back to IPv4");
            let sock = new_udp_socket(Domain::IPV4)
                .map_err(|e| Error::platform(format!("Could not create a UDP socket: {e}")))?;
            (sock, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        }
    };

    let (sock, addr) = sock;

    host.protect_socket(sock.as_raw_fd())?;

    if let Some(size) = profile.udp_buffer_size {
        if let Err(err) = sock.set_recv_buffer_size(size) {
            debug!("Could not set the UDP receive buffer size: {err}");
        }

        if let Err(err) = sock.set_send_buffer_size(size) {
            debug!("Could not set the UDP send buffer size: {err}");
        }
    }

    sock.bind(&addr.into())
        .map_err(|e| Error::platform(format!("Could not bind the UDP socket: {e}")))?;

    Ok(sock.into())
}

fn new_udp_socket(domain: Domain) -> io::Result<Socket> {
    let ret = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    ret.set_nonblocking(true)?;
    ret.set_cloexec(true)?;

    Ok(ret)
}

// ProtectedUdpFactory creates the UDP sockets of the WireGuard device and
// excludes them from the tunnel whenever the host requires so.
pub struct ProtectedUdpFactory {
    inner: UdpSocketFactory,
    host: Arc<Host>,
}

impl ProtectedUdpFactory {
    pub fn new(host: Arc<Host>, profile: &Profile) -> ProtectedUdpFactory {
        ProtectedUdpFactory {
            inner: UdpSocketFactory {
                recv_buffer_size: profile.udp_buffer_size,
                send_buffer_size: profile.udp_buffer_size,
            },
            host,
        }
    }
}

impl UdpTransportFactory for ProtectedUdpFactory {
    type Send = UdpSocket;
    type Recv = UdpSocket;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let (tx, rx) = self.inner.bind(params).await?;

        self.host
            .protect_socket(tx.as_fd().as_raw_fd())
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;

        Ok((tx, rx))
    }
}
