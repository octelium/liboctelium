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

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod darwin;

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use darwin::find_utun_fd;

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::errors::{Error, Result};
use crate::stats::Stats;

const IPV4_VERSION: u8 = 4;
const IPV6_VERSION: u8 = 6;

// Darwin utun interfaces prefix every packet with its 4-byte address family.
const PI_LEN: usize = 4;

struct TunFd {
    fd: AsyncFd<OwnedFd>,
    has_pi: bool,
}

struct TunInner {
    fd_tx: watch::Sender<Option<Arc<TunFd>>>,
    mtu_tx: watch::Sender<u16>,
    stats: Arc<Stats>,
}

// Tun is a TUN interface whose file descriptor can be swapped whenever the
// host establishes the tunnel interface again (e.g. VpnService.Builder on
// Android creates a new interface upon every reconfiguration). Every clone
// keeps its own view of the current file descriptor.
pub struct Tun {
    inner: Arc<TunInner>,
    fd_rx: watch::Receiver<Option<Arc<TunFd>>>,
}

impl Clone for Tun {
    fn clone(&self) -> Self {
        Tun {
            inner: self.inner.clone(),
            fd_rx: self.inner.fd_tx.subscribe(),
        }
    }
}

impl TunFd {
    fn new(fd: OwnedFd) -> Result<TunFd> {
        set_nonblocking(fd.as_raw_fd()).map_err(|e| {
            Error::platform(format!("Could not set the TUN device as non-blocking: {e}"))
        })?;

        let fd = AsyncFd::with_interest(fd, Interest::READABLE | Interest::WRITABLE)
            .map_err(|e| Error::platform(format!("Could not register the TUN device: {e}")))?;

        Ok(TunFd {
            fd,
            has_pi: cfg!(any(target_os = "ios", target_os = "macos")),
        })
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| read_packet(fd.get_ref().as_raw_fd(), buf, self.has_pi)) {
                Ok(ret) => return ret,
                Err(_would_block) => continue,
            }
        }
    }

    async fn write(&self, pkt: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|fd| write_packet(fd.get_ref().as_raw_fd(), pkt, self.has_pi)) {
                Ok(ret) => return ret,
                Err(_would_block) => continue,
            }
        }
    }
}

impl Tun {
    pub fn new(fd: OwnedFd, mtu: u32, stats: Arc<Stats>) -> Result<Tun> {
        let (fd_tx, fd_rx) = watch::channel(Some(Arc::new(TunFd::new(fd)?)));
        let (mtu_tx, _) = watch::channel(mtu as u16);

        Ok(Tun {
            inner: Arc::new(TunInner {
                fd_tx,
                mtu_tx,
                stats,
            }),
            fd_rx,
        })
    }

    pub fn swap(&self, fd: OwnedFd) -> Result<()> {
        let fd = Arc::new(TunFd::new(fd)?);

        let mut ret = Ok(());
        self.inner.fd_tx.send_modify(|cur| {
            if cur.is_none() {
                ret = Err(Error::invalid_state("The TUN device is closed"));
                return;
            }
            *cur = Some(fd);
        });

        ret
    }

    pub fn set_mtu(&self, mtu: u32) {
        self.inner.mtu_tx.send_if_modified(|cur| {
            if *cur == mtu as u16 {
                return false;
            }
            *cur = mtu as u16;
            true
        });
    }

    pub fn close(&self) {
        self.inner.fd_tx.send_replace(None);
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.inner.stats
    }

    // read reads a single packet from the TUN interface. It only fails once
    // the TUN interface is closed.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(cur) = self.fd_rx.borrow_and_update().clone() else {
                return Err(get_closed_err());
            };

            let err = tokio::select! {
                res = cur.read(buf) => match res {
                    Ok(n) if n > 0 => {
                        self.inner.stats.add_tx(n);
                        return Ok(n);
                    }
                    Ok(_) => None,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => Some(e),
                },
                res = self.fd_rx.changed() => {
                    if res.is_err() {
                        return Err(get_closed_err());
                    }
                    continue;
                }
            };

            match &err {
                Some(err) => {
                    warn!("Could not read from the TUN device: {err}. Waiting for a new one")
                }
                None => warn!("The TUN device has been closed. Waiting for a new one"),
            }

            if self.fd_rx.changed().await.is_err() {
                return Err(get_closed_err());
            }
        }
    }

    // write writes a single packet to the TUN interface. The packet is dropped
    // on failure.
    pub async fn write(&self, pkt: &[u8]) -> io::Result<()> {
        let Some(cur) = self.inner.fd_tx.borrow().clone() else {
            return Err(get_closed_err());
        };

        match cur.write(pkt).await {
            Ok(()) => {
                self.inner.stats.add_rx(pkt.len());
            }
            Err(e) => {
                self.inner.stats.add_dropped();
                debug!("Could not write to the TUN device: {e}");
            }
        }

        Ok(())
    }
}

impl IpRecv for Tun {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let mut packet = pool.get();
            let n = self.read(&mut packet[..]).await?;
            packet.truncate(n);

            match packet.try_into_ip() {
                Ok(packet) => return Ok(std::iter::once(packet)),
                Err(_) => self.inner.stats.add_dropped(),
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::from(self.inner.mtu_tx.subscribe())
    }
}

impl IpSend for Tun {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.write(&packet.into_bytes()).await
    }
}

fn get_closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "The TUN device is closed")
}

pub fn get_ip_version(pkt: &[u8]) -> Option<u8> {
    match pkt.first()? >> 4 {
        IPV4_VERSION => Some(IPV4_VERSION),
        IPV6_VERSION => Some(IPV6_VERSION),
        _ => None,
    }
}

pub fn get_destination(pkt: &[u8]) -> Option<std::net::IpAddr> {
    match get_ip_version(pkt)? {
        IPV4_VERSION => {
            let dst: [u8; 4] = pkt.get(16..20)?.try_into().ok()?;
            Some(std::net::Ipv4Addr::from(dst).into())
        }
        _ => {
            let dst: [u8; 16] = pkt.get(24..40)?.try_into().ok()?;
            Some(std::net::Ipv6Addr::from(dst).into())
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }

    if flags & libc::O_NONBLOCK != 0 {
        return Ok(());
    }

    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn read_packet(fd: RawFd, buf: &mut [u8], has_pi: bool) -> io::Result<usize> {
    if !has_pi {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(n as usize);
    }

    let mut hdr = [0u8; PI_LEN];
    let iov = [
        libc::iovec {
            iov_base: hdr.as_mut_ptr() as *mut libc::c_void,
            iov_len: PI_LEN,
        },
        libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        },
    ];

    let n = unsafe { libc::readv(fd, iov.as_ptr(), iov.len() as libc::c_int) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((n as usize).saturating_sub(PI_LEN))
}

fn write_packet(fd: RawFd, pkt: &[u8], has_pi: bool) -> io::Result<()> {
    let n = if !has_pi {
        unsafe { libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) }
    } else {
        let family = match get_ip_version(pkt) {
            Some(IPV6_VERSION) => libc::AF_INET6,
            Some(_) => libc::AF_INET,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid IP packet",
                ));
            }
        };

        let hdr = (family as u32).to_be_bytes();
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr() as *mut libc::c_void,
                iov_len: PI_LEN,
            },
            libc::iovec {
                iov_base: pkt.as_ptr() as *mut libc::c_void,
                iov_len: pkt.len(),
            },
        ];

        unsafe { libc::writev(fd, iov.as_ptr(), iov.len() as libc::c_int) }
    };

    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_destination() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[16..20].copy_from_slice(&[10, 1, 2, 3]);
        assert_eq!(get_destination(&v4), Some("10.1.2.3".parse().unwrap()));
        assert_eq!(get_destination(&v4[..19]), None);

        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[24..40].copy_from_slice(&"fdee::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(get_destination(&v6), Some("fdee::1".parse().unwrap()));
        assert_eq!(get_destination(&v6[..39]), None);

        assert_eq!(get_destination(&[0x10; 40]), None);
        assert_eq!(get_destination(&[]), None);
    }
}
