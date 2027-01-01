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
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[cfg(any(target_os = "ios", target_os = "macos"))]
use super::darwin;
use super::{IPV6_VERSION, get_ip_version};
use crate::errors::{Error, Result};

// Darwin utun interfaces prefix every packet with its 4-byte address family.
const PI_LEN: usize = 4;

// A packet is dropped if the TUN interface does not accept it in time.
const WRITE_TIMEOUT: Duration = Duration::from_millis(50);

#[cfg(any(target_os = "linux", target_os = "android"))]
const READ_INTEREST: Interest = Interest::READABLE.add(Interest::ERROR);
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const READ_INTEREST: Interest = Interest::READABLE;

pub type TunHandle = OwnedFd;

pub struct OSTun {
    fd: AsyncFd<OwnedFd>,
    has_pi: bool,
    is_stalled: AtomicBool,
}

impl OSTun {
    pub fn new(fd: OwnedFd) -> Result<OSTun> {
        set_nonblocking(fd.as_raw_fd()).map_err(|e| {
            Error::platform(format!("Could not set the TUN device as non-blocking: {e}"))
        })?;

        let fd = AsyncFd::with_interest(fd, Interest::READABLE | Interest::WRITABLE)
            .map_err(|e| Error::platform(format!("Could not register the TUN device: {e}")))?;

        let has_pi = has_packet_info(fd.get_ref().as_raw_fd());

        Ok(OSTun {
            fd,
            has_pi,
            is_stalled: AtomicBool::new(false),
        })
    }

    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.fd.try_io(Interest::READABLE, |fd| {
            read_packet(fd.as_raw_fd(), buf, self.has_pi)
        })
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.ready(READ_INTEREST).await?;
            match guard.try_io(|fd| read_packet(fd.get_ref().as_raw_fd(), buf, self.has_pi)) {
                Ok(ret) => return ret,
                Err(_would_block) => continue,
            }
        }
    }

    fn try_write(&self, pkt: &[u8]) -> io::Result<()> {
        self.fd.try_io(Interest::WRITABLE, |fd| {
            write_packet(fd.as_raw_fd(), pkt, self.has_pi)
        })
    }

    pub async fn write(&self, pkt: &[u8]) -> io::Result<()> {
        match self.try_write(pkt) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if self.is_stalled.load(Ordering::Relaxed) {
                    return Err(err);
                }
            }
            ret => {
                self.is_stalled.store(false, Ordering::Relaxed);
                return ret;
            }
        }

        tokio::time::timeout(WRITE_TIMEOUT, async {
            loop {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|fd| write_packet(fd.get_ref().as_raw_fd(), pkt, self.has_pi)) {
                    Ok(ret) => return ret,
                    Err(_would_block) => continue,
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            self.is_stalled.store(true, Ordering::Relaxed);
            Err(io::ErrorKind::TimedOut.into())
        })
    }
}

pub fn is_closed_err(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if err.raw_os_error() == Some(libc::EBADFD) {
        return true;
    }

    matches!(
        err.raw_os_error(),
        Some(
            libc::EBADF
                | libc::ENXIO
                | libc::ENODEV
                | libc::EPIPE
                | libc::ENOTCONN
                | libc::EDESTADDRREQ
                | libc::ECONNREFUSED
                | libc::ECONNRESET
        )
    )
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn has_packet_info(fd: RawFd) -> bool {
    darwin::is_utun(fd)
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn has_packet_info(_fd: RawFd) -> bool {
    false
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

    let len = if has_pi {
        pkt.len() + PI_LEN
    } else {
        pkt.len()
    };
    if n as usize != len {
        return Err(io::ErrorKind::WriteZero.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;

    use crate::stats::Stats;
    use crate::tun::{PACKET_BUF_SIZE, Tun};

    #[tokio::test]
    async fn test_tun() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        let (a, os_a) = UnixDatagram::pair().unwrap();
        let mut tun = Tun::new(a.into(), Arc::new(Stats::default())).unwrap();
        let mut buf = [0u8; PACKET_BUF_SIZE];

        os_a.send(b"one").unwrap();
        os_a.send(b"two").unwrap();
        assert_eq!(tun.read(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf[..3], b"one");
        assert_eq!(tun.try_read(&mut buf), Some(3));
        assert_eq!(&buf[..3], b"two");
        assert_eq!(tun.try_read(&mut buf), None);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), tun.wait_failed())
                .await
                .is_err()
        );

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        os_a.send(b"").unwrap();
        let mut reader = tun.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; PACKET_BUF_SIZE];
            let n = reader.read(&mut buf).await?;
            Ok::<_, io::Error>(buf[..n].to_vec())
        });
        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        tokio::time::timeout(TIMEOUT, tun.wait_failed())
            .await
            .unwrap();

        let (b, os_b) = UnixDatagram::pair().unwrap();
        tun.swap(b.into()).unwrap();
        os_b.send(b"three").unwrap();
        let ret = tokio::time::timeout(TIMEOUT, handle).await.unwrap();
        assert_eq!(ret.unwrap().unwrap(), b"three");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), tun.wait_failed())
                .await
                .is_err()
        );

        tun.close();
        assert!(tun.read(&mut buf).await.is_err());
        assert!(tun.write(&[(b"x", 1)]).await.is_err());
    }

    #[tokio::test]
    async fn test_tun_swap() {
        let (a, os_a) = UnixDatagram::pair().unwrap();
        let tun = Tun::new(a.into(), Arc::new(Stats::default())).unwrap();
        let writer = tun.clone();
        let mut reader = tun.clone();
        let mut buf = [0u8; PACKET_BUF_SIZE];

        os_a.send(b"one").unwrap();
        assert_eq!(reader.read(&mut buf).await.unwrap(), 3);
        writer.write(&[(b"two", 3)]).await.unwrap();
        assert_eq!(os_a.recv(&mut buf).unwrap(), 3);

        let (b, os_b) = UnixDatagram::pair().unwrap();
        tun.swap(b.into()).unwrap();
        os_b.send(b"three").unwrap();
        assert_eq!(reader.read(&mut buf).await.unwrap(), 5);
        assert!(os_a.send(b"x").is_err());

        writer.write(&[(b"four", 4)]).await.unwrap();
        assert_eq!(os_b.recv(&mut buf).unwrap(), 4);
    }

    #[tokio::test]
    async fn test_tun_write_failure() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        let (a, os_a) = UnixDatagram::pair().unwrap();
        let tun = Tun::new(a.into(), Arc::new(Stats::default())).unwrap();

        drop(os_a);
        tun.write(&[(b"x", 1)]).await.unwrap();
        assert_eq!(tun.stats().get().rx_dropped_packets, 1);
        tokio::time::timeout(TIMEOUT, tun.wait_failed())
            .await
            .unwrap();

        let (b, os_b) = UnixDatagram::pair().unwrap();
        tun.swap(b.into()).unwrap();
        assert!(!tun.inner.set_failed(1));
        tun.write(&[(b"y", 1)]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), tun.wait_failed())
                .await
                .is_err()
        );

        drop(os_b);
    }

    #[test]
    fn test_is_closed_err() {
        for (err, ret) in [
            (libc::ENXIO, true),
            (libc::EBADF, true),
            (libc::EAGAIN, false),
            (libc::ENOBUFS, false),
            (libc::EMSGSIZE, false),
            (libc::EINVAL, false),
        ] {
            assert_eq!(
                is_closed_err(&io::Error::from_raw_os_error(err)),
                ret,
                "{err}"
            );
        }
        assert!(!is_closed_err(&io::ErrorKind::TimedOut.into()));
    }

    #[tokio::test]
    async fn test_tun_write_backpressure() {
        let (a, os_a) = UnixDatagram::pair().unwrap();
        let tun = Tun::new(a.into(), Arc::new(Stats::default())).unwrap();

        let pkt = ([0u8; 1024], 1024);
        while tun.stats().get().rx_dropped_packets == 0 {
            tun.write(&[pkt]).await.unwrap();
        }

        let start = tokio::time::Instant::now();
        tun.write(&[pkt; 100]).await.unwrap();
        assert!(start.elapsed() < WRITE_TIMEOUT * 10);
        assert_eq!(tun.stats().get().rx_dropped_packets, 101);

        let rx_packets = tun.stats().get().rx_packets;
        let mut buf = [0u8; 1024];
        while tun.stats().get().rx_packets == rx_packets {
            os_a.recv(&mut buf).unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            tun.write(&[pkt]).await.unwrap();
        }
    }
}
