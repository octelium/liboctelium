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

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;

use bytes::BytesMut;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::debug;

use crate::errors::{Error, Result};
use crate::host::Host;
use crate::profile::Profile;
use crate::socket::bind_udp;

pub const MAX_DATAGRAM_SIZE: usize = 2048;
const MAX_COALESCED_SIZE: usize = 65535;

const SEND_TIMEOUT: Duration = Duration::from_millis(100);

pub struct WgSocket {
    io: UdpSocket,
    state: UdpSocketState,
    is_ipv6: bool,
}

// RecvBuffer holds the datagrams of a single receive operation.
pub struct RecvBuffer {
    bufs: Vec<Vec<u8>>,
    metas: Vec<RecvMeta>,
    len: usize,
}

// SendBatch coalesces the consecutive datagrams of the same destination and
// size whenever the platform supports it.
pub struct SendBatch {
    dst: Option<SocketAddr>,
    buf: BytesMut,
    segment_size: usize,
    segments: usize,
    is_sealed: bool,
}

impl WgSocket {
    pub fn bind(host: &Host, profile: &Profile) -> Result<WgSocket> {
        let sock = bind_udp(host, profile)?;

        let map_err = |e: io::Error| {
            Error::platform(format!("Could not create the WireGuard UDP socket: {e}"))
        };

        let is_ipv6 = sock.local_addr().map_err(map_err)?.is_ipv6();
        let state = UdpSocketState::new((&sock).into()).map_err(map_err)?;

        if let Err(err) = allow_fragmentation(sock.as_raw_fd(), is_ipv6) {
            debug!("Could not allow the fragmentation of the WireGuard datagrams: {err}");
        }

        Ok(WgSocket {
            io: UdpSocket::from_std(sock).map_err(map_err)?,
            state,
            is_ipv6,
        })
    }

    pub fn new_recv_buffer(&self, profile: &Profile) -> RecvBuffer {
        let size = if self.state.gro_segments() > 1 {
            MAX_COALESCED_SIZE
        } else {
            MAX_DATAGRAM_SIZE
        };

        let n = profile.udp_recv_buffers.clamp(1, quinn_udp::BATCH_SIZE);

        RecvBuffer {
            bufs: vec![vec![0; size]; n],
            metas: vec![RecvMeta::default(); n],
            len: 0,
        }
    }

    pub async fn recv(&self, buf: &mut RecvBuffer) -> io::Result<()> {
        loop {
            self.io.readable().await?;
            if self.try_recv(buf)? {
                return Ok(());
            }
        }
    }

    // try_recv returns false whenever there is nothing to receive.
    pub fn try_recv(&self, buf: &mut RecvBuffer) -> io::Result<bool> {
        buf.len = 0;

        let mut iovs: Vec<IoSliceMut<'_>> =
            buf.bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();

        match self.io.try_io(Interest::READABLE, || {
            self.state
                .recv((&self.io).into(), &mut iovs, &mut buf.metas)
        }) {
            Ok(n) => {
                buf.len = n;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn do_send(
        &self,
        dst: SocketAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        let transmit = Transmit {
            destination: self.get_destination(dst)?,
            ecn: None,
            contents,
            segment_size,
            src_ip: None,
        };

        let try_send = || {
            self.io.try_io(Interest::WRITABLE, || {
                self.state.try_send((&self.io).into(), &transmit)
            })
        };

        match try_send() {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            ret => return ret,
        }

        tokio::time::timeout(SEND_TIMEOUT, async {
            loop {
                self.io.writable().await?;
                match try_send() {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    ret => return ret,
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    fn get_destination(&self, dst: SocketAddr) -> io::Result<SocketAddr> {
        match (dst, self.is_ipv6) {
            (SocketAddr::V4(dst), true) => Ok(SocketAddr::new(
                IpAddr::V6(dst.ip().to_ipv6_mapped()),
                dst.port(),
            )),
            (SocketAddr::V6(_), false) => Err(io::ErrorKind::NetworkUnreachable.into()),
            _ => Ok(dst),
        }
    }

    // flush sends the batch. It returns the number of its datagrams along with
    // its destination if it could not be sent.
    pub async fn flush(
        &self,
        batch: &mut SendBatch,
    ) -> std::result::Result<(), (SocketAddr, usize, io::Error)> {
        let Some(dst) = batch.dst else {
            return Ok(());
        };

        let segments = batch.segments;
        let ret = self.send_batch(dst, batch).await;
        batch.clear();

        ret.map_err(|err| (dst, segments, err))
    }

    async fn send_batch(&self, dst: SocketAddr, batch: &SendBatch) -> io::Result<()> {
        if batch.segments == 1 {
            return self.do_send(dst, &batch.buf, None).await;
        }

        match self
            .do_send(dst, &batch.buf, Some(batch.segment_size))
            .await
        {
            // The datagrams that exceed the MTU of the network can only be
            // fragmented if they are sent separately.
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)
                ) => {}
            ret => return ret,
        }

        for pkt in batch.buf.chunks(batch.segment_size) {
            self.do_send(dst, pkt, None).await?;
        }

        Ok(())
    }

    fn get_max_segments(&self) -> usize {
        self.state.max_gso_segments()
    }
}

impl RecvBuffer {
    pub fn iter(&self) -> impl Iterator<Item = (SocketAddr, &[u8])> {
        self.metas[..self.len]
            .iter()
            .zip(&self.bufs)
            .flat_map(|(meta, buf)| {
                let src = SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
                buf[..meta.len.min(buf.len())]
                    .chunks(meta.stride.max(1))
                    .map(move |pkt| (src, pkt))
            })
    }
}

impl SendBatch {
    pub fn new() -> SendBatch {
        SendBatch {
            dst: None,
            buf: BytesMut::new(),
            segment_size: 0,
            segments: 0,
            is_sealed: false,
        }
    }

    pub fn clear(&mut self) {
        self.dst = None;
        self.buf.clear();
        self.segment_size = 0;
        self.segments = 0;
        self.is_sealed = false;
    }

    // push returns false whenever the batch must be flushed before pkt can be
    // added to it.
    pub fn push(&mut self, sock: &WgSocket, dst: SocketAddr, pkt: &[u8]) -> bool {
        self.do_push(sock.get_max_segments(), dst, pkt)
    }

    fn do_push(&mut self, max_segments: usize, dst: SocketAddr, pkt: &[u8]) -> bool {
        if self.dst.is_none() {
            self.dst = Some(dst);
            self.segment_size = pkt.len();
        } else if self.dst != Some(dst)
            || self.is_sealed
            || self.segments >= max_segments
            || pkt.len() > self.segment_size
            || self.buf.len() + pkt.len() > MAX_COALESCED_SIZE - MAX_DATAGRAM_SIZE
        {
            return false;
        }

        self.is_sealed = pkt.len() < self.segment_size;
        self.segments += 1;
        self.buf.extend_from_slice(pkt);

        true
    }
}

// allow_fragmentation reverts the path MTU discovery options that are set by
// quinn-udp since WireGuard does not discover the path MTU.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn allow_fragmentation(fd: i32, is_ipv6: bool) -> io::Result<()> {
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
fn allow_fragmentation(fd: i32, is_ipv6: bool) -> io::Result<()> {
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
fn allow_fragmentation(_fd: i32, _is_ipv6: bool) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_send_batch() {
        let a: SocketAddr = "1.2.3.4:1".parse().unwrap();
        let b: SocketAddr = "1.2.3.4:2".parse().unwrap();

        let mut batch = SendBatch::new();
        assert!(batch.do_push(3, a, &[1; 100]));
        assert!(!batch.do_push(3, b, &[1; 100]));
        assert!(!batch.do_push(3, a, &[1; 101]));
        assert!(batch.do_push(3, a, &[1; 100]));
        assert!(batch.do_push(3, a, &[1; 50]));
        assert!(!batch.do_push(3, a, &[1; 50]));
        assert_eq!(batch.segments, 3);
        assert_eq!(batch.buf.len(), 250);

        batch.clear();
        assert!(batch.do_push(3, a, &[1; 100]));
        assert!(batch.do_push(3, a, &[1; 50]));
        assert!(!batch.do_push(3, a, &[1; 50]));

        batch.clear();
        assert!(batch.do_push(1, a, &[1; 100]));
        assert!(!batch.do_push(1, a, &[1; 100]));
    }

    #[test]
    fn test_recv_buffer() {
        let mut metas = vec![RecvMeta::default(); 2];
        metas[0].addr = "[::ffff:1.2.3.4]:1".parse().unwrap();
        metas[0].len = 5;
        metas[0].stride = 2;

        let buf = RecvBuffer {
            bufs: vec![vec![1, 2, 3, 4, 5, 6], vec![7]],
            metas,
            len: 1,
        };

        let src: SocketAddr = "1.2.3.4:1".parse().unwrap();
        let ret: Vec<_> = buf.iter().collect();
        assert_eq!(ret, vec![(src, &[1u8, 2][..]), (src, &[3, 4]), (src, &[5])]);
    }
}
