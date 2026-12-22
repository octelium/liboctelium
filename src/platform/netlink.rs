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

//! A minimal rtnetlink client that only implements the few requests needed to
//! configure the tunnel interface.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ipnetwork::IpNetwork;

const NLMSG_HDR_LEN: usize = 16;
const RECV_BUF_SIZE: usize = 8192;
const RECV_TIMEOUT_SECONDS: libc::time_t = 5;

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    pub fn new() -> io::Result<Netlink> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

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

    pub fn set_link_up(&mut self, index: u32, mtu: u32) -> io::Result<()> {
        let mut body = Vec::with_capacity(32);
        body.push(libc::AF_UNSPEC as u8);
        body.push(0);
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&(index as i32).to_ne_bytes());
        body.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        body.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        put_attr(&mut body, libc::IFLA_MTU, &mtu.to_ne_bytes());

        self.request(libc::RTM_NEWLINK, 0, &body)
    }

    pub fn add_addr(&mut self, index: u32, addr: &IpNetwork) -> io::Result<()> {
        self.request(
            libc::RTM_NEWADDR,
            (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16,
            &get_addr_body(index, addr),
        )
    }

    pub fn delete_addr(&mut self, index: u32, addr: &IpNetwork) -> io::Result<()> {
        self.request(libc::RTM_DELADDR, 0, &get_addr_body(index, addr))
    }

    pub fn add_route(&mut self, index: u32, dst: &IpNetwork) -> io::Result<()> {
        match self.request(
            libc::RTM_NEWROUTE,
            (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16,
            &get_route_body(index, dst),
        ) {
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            res => res,
        }
    }

    pub fn delete_route(&mut self, index: u32, dst: &IpNetwork) -> io::Result<()> {
        self.request(libc::RTM_DELROUTE, 0, &get_route_body(index, dst))
    }

    fn request(&mut self, typ: u16, flags: u16, body: &[u8]) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;

        let msg = get_msg(
            typ,
            flags | (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            seq,
            body,
        );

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

        let mut buf = vec![0u8; RECV_BUF_SIZE];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            if let Some(res) = parse_ack(&buf[..n as usize], seq) {
                return res;
            }
        }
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

fn put_attr(buf: &mut Vec<u8>, typ: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&typ.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len() + (4 - len % 4) % 4, 0);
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
    ret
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

// parse_ack returns the result of the request whose ack is found in buf.
fn parse_ack(mut buf: &[u8], seq: u32) -> Option<io::Result<()>> {
    while buf.len() >= NLMSG_HDR_LEN {
        let len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let typ = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
        let msg_seq = u32::from_ne_bytes(buf[8..12].try_into().ok()?);

        if len < NLMSG_HDR_LEN || len > buf.len() {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid netlink message",
            )));
        }

        if typ == libc::NLMSG_ERROR as u16 && msg_seq == seq {
            let errno = i32::from_ne_bytes(buf.get(16..20)?.try_into().ok()?);
            if errno == 0 {
                return Some(Ok(()));
            }
            return Some(Err(io::Error::from_raw_os_error(-errno)));
        }

        let aligned = (len + 3) & !3;
        buf = buf.get(aligned..).unwrap_or(&[]);
    }

    None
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
    }

    #[test]
    fn test_get_route_body() {
        let body = get_route_body(7, &"10.1.2.3/16".parse().unwrap());
        assert_eq!(body[0], libc::AF_INET as u8);
        assert_eq!(body[1], 16);
        assert_eq!(body[4], libc::RT_TABLE_MAIN);
        assert_eq!(&body[16..20], &[10, 1, 0, 0]);
        assert_eq!(u32::from_ne_bytes(body[24..28].try_into().unwrap()), 7);
    }

    #[test]
    fn test_parse_ack() {
        let mut ack = get_msg(libc::NLMSG_ERROR as u16, 0, 5, &0i32.to_ne_bytes());
        ack.extend_from_slice(&[0u8; 16]);
        let n = ack.len() as u32;
        ack[0..4].copy_from_slice(&n.to_ne_bytes());
        assert!(parse_ack(&ack, 5).unwrap().is_ok());
        assert!(parse_ack(&ack, 6).is_none());

        let mut nack = get_msg(
            libc::NLMSG_ERROR as u16,
            0,
            5,
            &(-libc::EEXIST).to_ne_bytes(),
        );
        nack.extend_from_slice(&[0u8; 16]);
        let n = nack.len() as u32;
        nack[0..4].copy_from_slice(&n.to_ne_bytes());
        assert_eq!(
            parse_ack(&nack, 5).unwrap().unwrap_err().raw_os_error(),
            Some(libc::EEXIST)
        );
    }
}
