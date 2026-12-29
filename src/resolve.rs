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

use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;

use crate::host::Host;
use crate::socket::{get_domain, new_udp_socket};

// The timeout of synthesizing the addresses of all the endpoints combined.
const SYNTHESIS_TIMEOUT: Duration = Duration::from_secs(3);

// Endpoints are ordered by their usability. The first ones are routable by the
// underlying network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    pub addrs: Vec<SocketAddr>,
    routable: usize,
}

impl Endpoints {
    // new returns the endpoints given the number of the routable ones.
    pub fn new(addrs: Vec<SocketAddr>, routable: usize) -> Endpoints {
        Endpoints { addrs, routable }
    }

    pub fn get_routable(&self) -> &[SocketAddr] {
        &self.addrs[..self.routable]
    }
}

// Resolver orders the addresses of the Gateways by their usability within the
// current underlying network.
pub struct Resolver<'a> {
    host: &'a Host,
    can_synthesize: bool,
    synthesis_deadline: Option<Instant>,
}

impl<'a> Resolver<'a> {
    pub fn new(host: &'a Host) -> Resolver<'a> {
        Resolver {
            host,
            can_synthesize: true,
            synthesis_deadline: None,
        }
    }

    // get_endpoints preserves the original order of the addresses except that
    // the ones that are not routable are tried last.
    pub async fn get_endpoints(&mut self, addrs: &[SocketAddr]) -> Endpoints {
        let (mut ret, unroutable) = split_routable(addrs, |addr| self.is_routable(addr));

        for addr in &unroutable {
            if !self.can_synthesize {
                break;
            }

            let deadline = *self
                .synthesis_deadline
                .get_or_insert_with(|| Instant::now() + SYNTHESIS_TIMEOUT);

            match tokio::time::timeout_at(deadline, synthesize(addr))
                .await
                .ok()
                .flatten()
            {
                Some(addrs) => {
                    for addr in addrs {
                        push_unique(&mut ret, addr);
                    }
                }
                None => self.can_synthesize = false,
            }
        }

        let routable = ret.len();
        ret.extend(unroutable);

        Endpoints::new(ret, routable)
    }

    // is_routable returns whether the underlying network has a route to addr.
    // No packet is sent.
    pub fn is_routable(&self, addr: &SocketAddr) -> bool {
        let addr = &SocketAddr::new(addr.ip().to_canonical(), addr.port());

        let Ok(sock) = new_udp_socket(get_domain(addr)) else {
            return false;
        };

        if self.host.protect_socket(sock.as_raw_fd()).is_err() {
            return false;
        }

        if let Err(err) = sock.connect(&(*addr).into()) {
            debug!("No route to the Gateway address: {addr}: {err}");
            return false;
        }

        sock.local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .is_some_and(|src| is_source_usable(&src.ip().to_canonical(), &addr.ip()))
    }
}

fn split_routable(
    addrs: &[SocketAddr],
    is_routable: impl Fn(&SocketAddr) -> bool,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let mut ret = Vec::with_capacity(addrs.len());
    let mut unroutable = Vec::new();

    for addr in addrs {
        if is_routable(addr) {
            push_unique(&mut ret, *addr);
        } else {
            push_unique(&mut unroutable, *addr);
        }
    }

    (ret, unroutable)
}

fn push_unique(lst: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !lst.contains(&addr) {
        lst.push(addr);
    }
}

fn is_source_usable(src: &IpAddr, dst: &IpAddr) -> bool {
    if src.is_unspecified() {
        return false;
    }

    if src.is_loopback() {
        return dst.is_loopback();
    }

    match (src, dst) {
        (IpAddr::V4(src), _) => !src.is_link_local(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            !src.is_unicast_link_local() && (!src.is_unique_local() || dst.is_unique_local())
        }
        _ => true,
    }
}

// synthesize returns the IPv6 addresses of an IPv4 endpoint within the
// IPv6-only networks that use DNS64/NAT64. It returns None if the network
// cannot be queried.
#[cfg(any(target_os = "ios", target_os = "macos"))]
async fn synthesize(endpoint: &SocketAddr) -> Option<Vec<SocketAddr>> {
    let endpoint = *endpoint;
    if endpoint.is_ipv6() {
        return Some(Vec::new());
    }

    tokio::task::spawn_blocking(move || get_synthesized_addrs(&endpoint))
        .await
        .ok()
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
async fn synthesize(_endpoint: &SocketAddr) -> Option<Vec<SocketAddr>> {
    None
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn get_synthesized_addrs(endpoint: &SocketAddr) -> Vec<SocketAddr> {
    let Ok(name) = std::ffi::CString::new(endpoint.ip().to_string()) else {
        return Vec::new();
    };

    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_DGRAM;
    hints.ai_flags = libc::AI_V4MAPPED_CFG | libc::AI_ADDRCONFIG;

    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    if unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut res) } != 0 {
        return Vec::new();
    }

    let mut ret = Vec::new();
    let mut cur = res;
    while let Some(info) = unsafe { cur.as_ref() } {
        if info.ai_family == libc::AF_INET6 && !info.ai_addr.is_null() {
            let addr = unsafe { &*(info.ai_addr as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
            if ip.to_ipv4_mapped().is_none() {
                debug!("Synthesized the Gateway address: {endpoint}: {ip}");
                ret.push(SocketAddr::new(ip.into(), endpoint.port()));
            }
        }
        cur = info.ai_next;
    }

    unsafe { libc::freeaddrinfo(res) };

    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_source_usable() {
        for (src, dst, ret) in [
            ("192.168.1.2", "1.2.3.4", true),
            ("0.0.0.0", "1.2.3.4", false),
            ("169.254.1.1", "1.2.3.4", false),
            ("127.0.0.1", "127.0.0.1", true),
            ("127.0.0.1", "1.2.3.4", false),
            ("2001:db8::1", "2001:db8::2", true),
            ("fe80::1", "2001:db8::2", false),
            ("fd00::1", "2001:db8::2", false),
            ("fd00::1", "fd00::2", true),
            ("::1", "::1", true),
            ("::1", "2001:db8::2", false),
        ] {
            assert_eq!(
                is_source_usable(&src.parse().unwrap(), &dst.parse().unwrap()),
                ret,
                "{src} {dst}"
            );
        }
    }

    #[tokio::test]
    async fn test_resolver() {
        let host = crate::host::tests::new_host();
        let mut resolver = Resolver::new(&host);

        let addrs = ["127.0.0.1:1", "[::ffff:127.0.0.1]:1", "127.0.0.1:1"]
            .map(|s| s.parse::<SocketAddr>().unwrap());
        for addr in &addrs {
            assert!(resolver.is_routable(addr), "{addr}");
        }

        let ret = resolver.get_endpoints(&addrs).await;
        assert_eq!(ret.addrs, addrs[..2]);
        assert_eq!(ret.get_routable(), &addrs[..2]);
    }

    #[test]
    fn test_split_routable() {
        let addrs = ["1.2.3.4:1", "1.2.3.5:1", "1.2.3.4:1", "1.2.3.6:1"]
            .map(|s| s.parse::<SocketAddr>().unwrap());

        let (ret, unroutable) = split_routable(&addrs, |addr| *addr != addrs[0]);
        assert_eq!(ret, [addrs[1], addrs[3]]);
        assert_eq!(unroutable, [addrs[0]]);
    }

    #[test]
    fn test_push_unique() {
        let mut lst = Vec::new();
        for addr in ["1.2.3.4:1", "1.2.3.4:1", "1.2.3.4:2"] {
            push_unique(&mut lst, addr.parse().unwrap());
        }
        assert_eq!(lst.len(), 2);
    }
}
