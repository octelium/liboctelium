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

//! A minimal netlink client that only implements the few requests needed to
//! configure the tunnel interface and the WireGuard implementation of the
//! kernel.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use ipnetwork::IpNetwork;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use zeroize::Zeroizing;

const NLMSG_HDR_LEN: usize = 16;
const NLA_HDR_LEN: usize = 4;
const LINK_HDR_LEN: usize = 16;
const ADDR_HDR_LEN: usize = 8;
const ROUTE_HDR_LEN: usize = 12;
const GENL_HDR_LEN: usize = 4;

const GENL_VERSION: u8 = 1;

const RECV_BUF_SIZE: usize = 32 * 1024;
const RECV_TIMEOUT_SECONDS: libc::time_t = 5;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_DUMP_ATTEMPTS: usize = 5;

const WIREGUARD_KIND: &str = "wireguard";

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub alias: String,
    pub is_wireguard: bool,
    pub is_up: bool,
    pub mtu: u32,
    pub stats: LinkStats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub dst: IpNetwork,
    pub index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub index: u32,
    pub is_link_deleted: bool,
}

pub struct Monitor {
    fd: AsyncFd<OwnedFd>,
}

struct Message<'a> {
    typ: u16,
    flags: u16,
    seq: u32,
    payload: &'a [u8],
}

impl Netlink {
    pub fn new() -> io::Result<Netlink> {
        Netlink::open(libc::NETLINK_ROUTE)
    }

    pub fn new_generic() -> io::Result<Netlink> {
        Netlink::open(libc::NETLINK_GENERIC)
    }

    fn open(protocol: i32) -> io::Result<Netlink> {
        let fd = open_socket(protocol, 0, 0)?;

        let timeout = libc::timeval {
            tv_sec: RECV_TIMEOUT_SECONDS,
            tv_usec: 0,
        };
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Netlink { fd, seq: 0 })
    }

    pub fn create_wireguard_link(&mut self, name: &str) -> io::Result<()> {
        let mut info = Vec::new();
        put_attr(&mut info, libc::IFLA_INFO_KIND, WIREGUARD_KIND.as_bytes());

        let mut body = get_link_body(0, 0, 0);
        put_attr(&mut body, libc::IFLA_IFNAME, &get_cstr(name));
        put_attr(
            &mut body,
            libc::IFLA_LINKINFO | libc::NLA_F_NESTED as u16,
            &info,
        );

        self.request(
            libc::RTM_NEWLINK,
            libc::NLM_F_CREATE | libc::NLM_F_EXCL,
            &body,
        )
    }

    pub fn delete_link(&mut self, index: u32) -> io::Result<()> {
        self.request(libc::RTM_DELLINK, 0, &get_link_body(index, 0, 0))
    }

    pub fn delete_link_by_name(&mut self, name: &str) -> io::Result<()> {
        let mut body = get_link_body(0, 0, 0);
        put_attr(&mut body, libc::IFLA_IFNAME, &get_cstr(name));

        self.request(libc::RTM_DELLINK, 0, &body)
    }

    pub fn set_link_alias(&mut self, index: u32, alias: &str) -> io::Result<()> {
        let mut body = get_link_body(index, 0, 0);
        put_attr(&mut body, libc::IFLA_IFALIAS, &get_cstr(alias));

        self.request(libc::RTM_NEWLINK, 0, &body)
    }

    pub fn set_link_up(&mut self, index: u32, mtu: u32) -> io::Result<()> {
        let mut body = get_link_body(index, libc::IFF_UP as u32, libc::IFF_UP as u32);
        put_attr(&mut body, libc::IFLA_MTU, &mtu.to_ne_bytes());

        self.request(libc::RTM_NEWLINK, 0, &body)
    }

    pub fn get_link(&mut self, index: u32) -> io::Result<Link> {
        let mut ret = None;
        self.exchange(
            libc::RTM_GETLINK,
            libc::NLM_F_ACK,
            &get_link_body(index, 0, 0),
            |payload| {
                ret = parse_link(payload);
                Ok(())
            },
        )?;

        ret.ok_or_else(get_invalid_err)
    }

    pub fn get_links(&mut self) -> io::Result<Vec<Link>> {
        self.dump(libc::RTM_GETLINK, &get_link_body(0, 0, 0), parse_link)
    }

    pub fn add_addr(&mut self, index: u32, addr: &IpNetwork) -> io::Result<()> {
        self.request(
            libc::RTM_NEWADDR,
            libc::NLM_F_CREATE | libc::NLM_F_REPLACE,
            &get_addr_body(index, addr),
        )
    }

    pub fn delete_addr(&mut self, index: u32, addr: &IpNetwork) -> io::Result<()> {
        self.request(libc::RTM_DELADDR, 0, &get_addr_body(index, addr))
    }

    pub fn get_addrs(&mut self, index: u32) -> io::Result<HashSet<IpNetwork>> {
        let ret = self.dump(libc::RTM_GETADDR, &[0u8; ADDR_HDR_LEN], |payload| {
            parse_addr(payload)
                .filter(|(idx, _)| *idx == index)
                .map(|(_, addr)| addr)
        })?;

        Ok(ret.into_iter().collect())
    }

    pub fn add_route(&mut self, index: u32, dst: &IpNetwork) -> io::Result<()> {
        self.request(
            libc::RTM_NEWROUTE,
            libc::NLM_F_CREATE | libc::NLM_F_EXCL,
            &get_route_body(index, dst),
        )
    }

    pub fn delete_route(&mut self, index: u32, dst: &IpNetwork) -> io::Result<()> {
        self.request(libc::RTM_DELROUTE, 0, &get_route_body(index, dst))
    }

    pub fn get_routes(&mut self, dst: &IpNetwork) -> io::Result<Vec<Route>> {
        self.dump_routes(get_family(&dst.ip()), |route| {
            route.dst.network() == dst.network() && route.dst.prefix() == dst.prefix()
        })
    }

    pub fn get_link_routes(&mut self, index: u32, is_ipv6: bool) -> io::Result<HashSet<IpNetwork>> {
        let family = if is_ipv6 {
            libc::AF_INET6
        } else {
            libc::AF_INET
        };
        let ret = self.dump_routes(family as u8, |route| route.index == index)?;

        Ok(ret.into_iter().map(|route| route.dst).collect())
    }

    fn dump_routes(&mut self, family: u8, f: impl Fn(&Route) -> bool) -> io::Result<Vec<Route>> {
        let mut body = [0u8; ROUTE_HDR_LEN];
        body[0] = family;

        self.dump(libc::RTM_GETROUTE, &body, |payload| {
            parse_route(payload).filter(&f)
        })
    }

    pub fn get_family_id(&mut self, name: &str) -> io::Result<u16> {
        let mut body = Vec::new();
        put_attr(
            &mut body,
            libc::CTRL_ATTR_FAMILY_NAME as u16,
            &get_cstr(name),
        );

        let mut ret = None;
        self.request_genl(
            libc::GENL_ID_CTRL as u16,
            libc::CTRL_CMD_GETFAMILY as u8,
            libc::NLM_F_ACK,
            &body,
            |attrs| {
                ret = get_attrs(attrs)
                    .find(|(typ, _)| *typ == libc::CTRL_ATTR_FAMILY_ID as u16)
                    .and_then(|(_, data)| Some(u16::from_ne_bytes(data.try_into().ok()?)));
                Ok(())
            },
        )?;

        ret.ok_or_else(get_invalid_err)
    }

    pub fn request_genl(
        &mut self,
        family: u16,
        cmd: u8,
        flags: i32,
        attrs: &[u8],
        mut f: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut body = Zeroizing::new(Vec::with_capacity(GENL_HDR_LEN + attrs.len()));
        body.extend_from_slice(&[cmd, GENL_VERSION, 0, 0]);
        body.extend_from_slice(attrs);

        self.exchange(family, flags, &body, |payload| {
            f(payload.get(GENL_HDR_LEN..).ok_or_else(get_invalid_err)?)
        })
    }

    fn request(&mut self, typ: u16, flags: i32, body: &[u8]) -> io::Result<()> {
        self.exchange(typ, flags | libc::NLM_F_ACK, body, |_| Ok(()))
    }

    fn dump<T>(
        &mut self,
        typ: u16,
        body: &[u8],
        parse: impl Fn(&[u8]) -> Option<T>,
    ) -> io::Result<Vec<T>> {
        let mut attempt = 1;

        loop {
            let mut ret = Vec::new();
            let res = self.exchange(typ, libc::NLM_F_DUMP, body, |payload| {
                ret.extend(parse(payload));
                Ok(())
            });

            match res {
                Err(err) if is_interrupted_err(&err) && attempt < MAX_DUMP_ATTEMPTS => attempt += 1,
                res => return res.map(|_| ret),
            }
        }
    }

    fn exchange(
        &mut self,
        typ: u16,
        flags: i32,
        body: &[u8],
        mut f: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);

        let msg = Zeroizing::new(get_msg(
            typ,
            (flags | libc::NLM_F_REQUEST) as u16,
            self.seq,
            body,
        ));

        let n = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut buf = Zeroizing::new(vec![0u8; RECV_BUF_SIZE]);
        let mut is_interrupted = false;
        let mut ret = Ok(());
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;

        loop {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }

            let n = match recv(&self.fd, &mut buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                ret => ret?,
            };

            for msg in get_messages(&buf[..n]) {
                let msg = msg?;
                if msg.seq != self.seq {
                    continue;
                }

                is_interrupted |= msg.flags & libc::NLM_F_DUMP_INTR as u16 != 0;

                match msg.typ as i32 {
                    libc::NLMSG_ERROR => return get_result(msg.payload).and(ret),
                    libc::NLMSG_DONE => {
                        get_result(msg.payload)?;
                        if is_interrupted {
                            return ret.and(Err(io::Error::from_raw_os_error(libc::EINTR)));
                        }
                        return ret;
                    }
                    _ if ret.is_ok() => ret = f(msg.payload),
                    _ => {}
                }
            }
        }
    }
}

impl Monitor {
    pub fn new() -> io::Result<Monitor> {
        let fd = open_socket(
            libc::NETLINK_ROUTE,
            libc::SOCK_NONBLOCK,
            (libc::RTMGRP_LINK
                | libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV6_ROUTE) as u32,
        )?;

        Ok(Monitor {
            fd: AsyncFd::with_interest(fd, Interest::READABLE)?,
        })
    }

    pub async fn recv(&self, buf: &mut Vec<u8>) -> io::Result<Option<Vec<Change>>> {
        buf.resize(RECV_BUF_SIZE, 0);

        loop {
            let mut guard = self.fd.readable().await?;

            match guard.try_io(|fd| recv(fd.get_ref(), buf)) {
                Ok(Ok(n)) => return Ok(Some(get_changes(&buf[..n]))),
                Ok(Err(err)) if err.raw_os_error() == Some(libc::ENOBUFS) => return Ok(None),
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => {}
            }
        }
    }
}

fn open_socket(protocol: i32, flags: i32, groups: u32) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags,
            protocol,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = groups;

    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

fn recv(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::MSG_TRUNC,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    if n as usize > buf.len() {
        return Err(get_invalid_err());
    }

    Ok(n as usize)
}

fn get_invalid_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid netlink message")
}

pub fn is_interrupted_err(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EINTR)
}

fn get_result(payload: &[u8]) -> io::Result<()> {
    match get_u32(payload, 0).map(|ret| ret as i32) {
        Some(errno) if errno < 0 => Err(io::Error::from_raw_os_error(-errno)),
        _ => Ok(()),
    }
}

fn get_msg(typ: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut ret = Vec::with_capacity(NLMSG_HDR_LEN + body.len());
    ret.extend_from_slice(&((NLMSG_HDR_LEN + body.len()) as u32).to_ne_bytes());
    ret.extend_from_slice(&typ.to_ne_bytes());
    ret.extend_from_slice(&flags.to_ne_bytes());
    ret.extend_from_slice(&seq.to_ne_bytes());
    ret.extend_from_slice(&0u32.to_ne_bytes());
    ret.extend_from_slice(body);
    ret
}

fn get_messages(mut buf: &[u8]) -> impl Iterator<Item = io::Result<Message<'_>>> {
    std::iter::from_fn(move || {
        if buf.len() < NLMSG_HDR_LEN {
            return None;
        }

        let len = get_u32(buf, 0)? as usize;
        let Some(payload) = buf.get(NLMSG_HDR_LEN..len) else {
            buf = &[];
            return Some(Err(get_invalid_err()));
        };

        let ret = Message {
            typ: get_u16(buf, 4)?,
            flags: get_u16(buf, 6)?,
            seq: get_u32(buf, 8)?,
            payload,
        };
        buf = buf.get(len.next_multiple_of(4)..).unwrap_or(&[]);

        Some(Ok(ret))
    })
}

fn get_u16(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        buf.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn get_u32(buf: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn get_u64(buf: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        buf.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn get_string(buf: &[u8]) -> String {
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn get_cstr(arg: &str) -> Vec<u8> {
    let mut ret = arg.as_bytes().to_vec();
    ret.push(0);
    ret
}

fn put_attr(buf: &mut Vec<u8>, typ: u16, data: &[u8]) {
    let len = NLA_HDR_LEN + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&typ.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len() + (4 - len % 4) % 4, 0);
}

fn get_attrs(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = get_u16(buf, 0)? as usize;
        let typ = get_u16(buf, 2)? & libc::NLA_TYPE_MASK as u16;
        let ret = buf.get(NLA_HDR_LEN..len)?;
        buf = buf.get(len.next_multiple_of(4)..).unwrap_or(&[]);

        Some((typ, ret))
    })
}

fn get_family(addr: &IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

fn get_addr_bytes(addr: &IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn parse_ip(buf: &[u8]) -> Option<IpAddr> {
    match buf.len() {
        4 => Some(<[u8; 4]>::try_from(buf).ok()?.into()),
        16 => Some(<[u8; 16]>::try_from(buf).ok()?.into()),
        _ => None,
    }
}

fn get_link_body(index: u32, flags: u32, change: u32) -> Vec<u8> {
    let mut ret = Vec::with_capacity(64);
    ret.extend_from_slice(&[libc::AF_UNSPEC as u8, 0, 0, 0]);
    ret.extend_from_slice(&index.to_ne_bytes());
    ret.extend_from_slice(&flags.to_ne_bytes());
    ret.extend_from_slice(&change.to_ne_bytes());
    ret
}

fn parse_link(buf: &[u8]) -> Option<Link> {
    let mut ret = Link {
        index: get_u32(buf, 4)?,
        is_up: get_u32(buf, 8)? & libc::IFF_UP as u32 != 0,
        ..Default::default()
    };

    for (typ, data) in get_attrs(buf.get(LINK_HDR_LEN..)?) {
        match typ {
            libc::IFLA_IFNAME => ret.name = get_string(data),
            libc::IFLA_IFALIAS => ret.alias = get_string(data),
            libc::IFLA_MTU => ret.mtu = get_u32(data, 0)?,
            libc::IFLA_LINKINFO => {
                ret.is_wireguard = get_attrs(data).any(|(typ, data)| {
                    typ == libc::IFLA_INFO_KIND && get_string(data) == WIREGUARD_KIND
                });
            }
            libc::IFLA_STATS64 => ret.stats = parse_stats(data)?,
            _ => {}
        }
    }

    Some(ret)
}

fn parse_stats(buf: &[u8]) -> Option<LinkStats> {
    let get = |idx: usize| get_u64(buf, idx * 8);

    Some(LinkStats {
        rx_packets: get(0)?,
        tx_packets: get(1)?,
        rx_bytes: get(2)?,
        tx_bytes: get(3)?,
        rx_dropped: get(4)?.saturating_add(get(6)?),
        tx_dropped: get(5)?.saturating_add(get(7)?),
    })
}

fn get_addr_body(index: u32, addr: &IpNetwork) -> Vec<u8> {
    let ip = addr.ip();

    let mut ret = Vec::with_capacity(48);
    ret.push(get_family(&ip));
    ret.push(addr.prefix());
    ret.push(0);
    ret.push(libc::RT_SCOPE_UNIVERSE);
    ret.extend_from_slice(&index.to_ne_bytes());
    put_attr(&mut ret, libc::IFA_LOCAL, &get_addr_bytes(&ip));
    put_attr(&mut ret, libc::IFA_ADDRESS, &get_addr_bytes(&ip));
    put_attr(
        &mut ret,
        libc::IFA_FLAGS,
        &libc::IFA_F_NOPREFIXROUTE.to_ne_bytes(),
    );
    ret
}

fn parse_addr(buf: &[u8]) -> Option<(u32, IpNetwork)> {
    let prefix = *buf.get(1)?;
    let index = get_u32(buf, 4)?;

    let attrs = buf.get(ADDR_HDR_LEN..)?;
    let get = |arg: u16| get_attrs(attrs).find(|(typ, _)| *typ == arg);
    let (_, ip) = get(libc::IFA_LOCAL).or_else(|| get(libc::IFA_ADDRESS))?;

    Some((index, IpNetwork::new(parse_ip(ip)?, prefix).ok()?))
}

fn get_route_body(index: u32, dst: &IpNetwork) -> Vec<u8> {
    let ip = dst.network();

    let mut ret = Vec::with_capacity(48);
    ret.push(get_family(&ip));
    ret.push(dst.prefix());
    ret.push(0);
    ret.push(0);
    ret.push(libc::RT_TABLE_MAIN);
    ret.push(libc::RTPROT_BOOT);
    ret.push(libc::RT_SCOPE_LINK);
    ret.push(libc::RTN_UNICAST);
    ret.extend_from_slice(&0u32.to_ne_bytes());
    put_attr(&mut ret, libc::RTA_DST, &get_addr_bytes(&ip));
    put_attr(&mut ret, libc::RTA_OIF, &index.to_ne_bytes());
    ret
}

fn parse_route(buf: &[u8]) -> Option<Route> {
    if *buf.get(4)? != libc::RT_TABLE_MAIN {
        return None;
    }

    let prefix = *buf.get(1)?;
    let mut dst = None;
    let mut index = 0;

    for (typ, data) in get_attrs(buf.get(ROUTE_HDR_LEN..)?) {
        match typ {
            libc::RTA_DST => dst = parse_ip(data),
            libc::RTA_OIF => index = get_u32(data, 0)?,
            _ => {}
        }
    }

    Some(Route {
        dst: IpNetwork::new(dst?, prefix).ok()?,
        index,
    })
}

fn get_changes(buf: &[u8]) -> Vec<Change> {
    get_messages(buf)
        .filter_map(|msg| {
            let msg = msg.ok()?;

            let index = match msg.typ {
                libc::RTM_NEWLINK | libc::RTM_DELLINK | libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                    get_u32(msg.payload, 4)?
                }
                libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
                    get_attrs(msg.payload.get(ROUTE_HDR_LEN..)?)
                        .find(|(typ, _)| *typ == libc::RTA_OIF)
                        .and_then(|(_, data)| get_u32(data, 0))?
                }
                _ => return None,
            };

            Some(Change {
                index,
                is_link_deleted: msg.typ == libc::RTM_DELLINK,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_put_attr() {
        let mut buf = Vec::new();
        put_attr(&mut buf, 1, &[1, 2, 3, 4, 5]);
        assert_eq!(buf.len(), 12);
        assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), 9);
        assert_eq!(&buf[4..9], &[1, 2, 3, 4, 5]);
        assert_eq!(&buf[9..], &[0, 0, 0]);

        put_attr(&mut buf, 2 | libc::NLA_F_NESTED as u16, &[6]);
        let attrs: Vec<(u16, &[u8])> = get_attrs(&buf).collect();
        assert_eq!(attrs, [(1, &[1, 2, 3, 4, 5][..]), (2, &[6][..])]);

        for buf in [&[][..], &[1], &[3, 0, 1, 0], &[9, 0, 1, 0, 1]] {
            assert_eq!(get_attrs(buf).count(), 0, "{buf:?}");
        }
    }

    #[test]
    fn test_get_route_body() {
        let body = get_route_body(7, &"10.1.2.3/16".parse().unwrap());
        assert_eq!(body[0], libc::AF_INET as u8);
        assert_eq!(body[1], 16);
        assert_eq!(body[4], libc::RT_TABLE_MAIN);
        assert_eq!(&body[16..20], &[10, 1, 0, 0]);
        assert_eq!(u32::from_ne_bytes(body[24..28].try_into().unwrap()), 7);

        assert_eq!(
            parse_route(&body),
            Some(Route {
                dst: "10.1.0.0/16".parse().unwrap(),
                index: 7
            })
        );

        let mut other = body.clone();
        other[4] = libc::RT_TABLE_LOCAL;
        assert!(parse_route(&other).is_none());
        assert!(parse_route(&body[..8]).is_none());
    }

    #[test]
    fn test_parse_addr() {
        for addr in ["10.1.2.3/24", "fdee::1/128"] {
            let addr: IpNetwork = addr.parse().unwrap();
            assert_eq!(parse_addr(&get_addr_body(7, &addr)), Some((7, addr)));
        }
        assert!(parse_addr(&[]).is_none());
    }

    #[test]
    fn test_parse_link() {
        let mut info = Vec::new();
        put_attr(&mut info, libc::IFLA_INFO_KIND, b"wireguard\0");
        let stats: Vec<u8> = (1..=23u64).flat_map(|n| n.to_ne_bytes()).collect();

        let mut body = get_link_body(7, libc::IFF_UP as u32, 0);
        put_attr(&mut body, libc::IFLA_IFNAME, b"octelium\0");
        put_attr(&mut body, libc::IFLA_IFALIAS, b"alias\0");
        put_attr(&mut body, libc::IFLA_MTU, &1280u32.to_ne_bytes());
        put_attr(&mut body, libc::IFLA_LINKINFO, &info);
        put_attr(&mut body, libc::IFLA_STATS64, &stats);

        assert_eq!(
            parse_link(&body),
            Some(Link {
                index: 7,
                name: "octelium".to_string(),
                alias: "alias".to_string(),
                is_wireguard: true,
                is_up: true,
                mtu: 1280,
                stats: LinkStats {
                    rx_packets: 1,
                    tx_packets: 2,
                    rx_bytes: 3,
                    tx_bytes: 4,
                    rx_dropped: 12,
                    tx_dropped: 14,
                },
            })
        );

        assert_eq!(
            parse_link(&get_link_body(8, 0, 0)),
            Some(Link {
                index: 8,
                ..Default::default()
            })
        );
        assert!(parse_link(&[0; 4]).is_none());
    }

    #[test]
    fn test_get_messages() {
        let mut buf = get_msg(
            libc::NLMSG_ERROR as u16,
            0,
            5,
            &(-libc::EEXIST).to_ne_bytes(),
        );
        buf.extend(get_msg(libc::NLMSG_DONE as u16, 2, 6, &0i32.to_ne_bytes()));

        let msgs: Vec<Message> = get_messages(&buf).map(|msg| msg.unwrap()).collect();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].typ, libc::NLMSG_ERROR as u16);
        assert_eq!(msgs[0].seq, 5);
        assert_eq!(
            get_result(msgs[0].payload).unwrap_err().raw_os_error(),
            Some(libc::EEXIST)
        );
        assert_eq!(msgs[1].flags, 2);
        assert!(get_result(msgs[1].payload).is_ok());

        let n = buf.len();
        assert!(get_messages(&buf[..n - 1]).any(|msg| msg.is_err()));
        buf[0..4].copy_from_slice(&1u32.to_ne_bytes());
        assert!(get_messages(&buf).next().unwrap().is_err());
    }

    #[test]
    fn test_get_changes() {
        let mut buf = get_msg(libc::RTM_NEWADDR, 0, 0, &{
            get_addr_body(3, &"10.1.2.3/24".parse().unwrap())
        });
        buf.extend(get_msg(libc::RTM_DELROUTE, 0, 0, &{
            get_route_body(4, &"10.1.0.0/16".parse().unwrap())
        }));
        buf.extend(get_msg(libc::RTM_DELLINK, 0, 0, &get_link_body(5, 0, 0)));
        buf.extend(get_msg(libc::NLMSG_NOOP as u16, 0, 0, &[]));

        let ret: Vec<(u32, bool)> = get_changes(&buf)
            .iter()
            .map(|c| (c.index, c.is_link_deleted))
            .collect();
        assert_eq!(ret, [(3, false), (4, false), (5, true)]);
    }

    #[test]
    fn test_netlink() {
        let mut nl = Netlink::new().unwrap();

        let links = nl.get_links().unwrap();
        let lo = links.iter().find(|l| l.name == "lo").unwrap();
        assert!(!lo.is_wireguard);
        assert_eq!(nl.get_link(lo.index).unwrap().name, "lo");

        let err = nl.get_link(i32::MAX as u32).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV));

        if lo.is_up {
            let addrs = nl.get_addrs(lo.index).unwrap();
            assert!(addrs.contains(&"127.0.0.1/8".parse().unwrap()), "{addrs:?}");
        }
        assert!(nl.get_addrs(i32::MAX as u32).unwrap().is_empty());

        let routes = nl.get_routes(&"192.0.2.0/24".parse().unwrap()).unwrap();
        assert!(routes.is_empty());

        let mut nl = Netlink::new_generic().unwrap();
        assert_eq!(nl.get_family_id("nlctrl").unwrap(), 16);
        let err = nl.get_family_id("octelium").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }
}
