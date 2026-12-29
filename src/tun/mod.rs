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
mod flow;

#[cfg(target_os = "macos")]
pub use darwin::create_utun;
pub use flow::Flow;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::errors::{Error, Result};
use crate::stats::Stats;

// PACKET_BUF_SIZE is enough for the largest supported MTU.
pub const PACKET_BUF_SIZE: usize = 2048;

const IPV4_VERSION: u8 = 4;
const IPV6_VERSION: u8 = 6;

const IPV4_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;

// Darwin utun interfaces prefix every packet with its 4-byte address family.
const PI_LEN: usize = 4;

// A packet is dropped if the TUN interface does not accept it in time.
const WRITE_TIMEOUT: Duration = Duration::from_millis(50);

pub const MAX_WRITE_PACKETS: usize = 64;

struct TunFd {
    fd: AsyncFd<OwnedFd>,
    has_pi: bool,
    is_stalled: AtomicBool,
}

enum TunIO {
    Fd(TunFd),
    Flow(Arc<Flow>),
}

struct TunDev {
    id: u64,
    io: TunIO,
}

struct TunInner {
    dev_tx: watch::Sender<Option<Arc<TunDev>>>,
    failed_tx: watch::Sender<u64>,
    cur_id: AtomicU64,
    stats: Arc<Stats>,
}

// Tun is a TUN interface whose file descriptor can be swapped whenever the
// host establishes the tunnel interface again (e.g. VpnService.Builder on
// Android creates a new interface upon every reconfiguration). Every reader
// keeps its own view of the current file descriptor.
pub struct Tun {
    inner: Arc<TunInner>,
    dev_rx: watch::Receiver<Option<Arc<TunDev>>>,
    cur: Option<Arc<TunDev>>,
    failed_id: u64,
}

impl TunInner {
    fn set_failed(&self, id: u64) -> bool {
        self.failed_tx.send_if_modified(|cur| {
            if id <= *cur || id != self.cur_id.load(Ordering::Acquire) {
                return false;
            }
            *cur = id;
            true
        })
    }
}

impl Clone for Tun {
    fn clone(&self) -> Self {
        Tun::from_inner(self.inner.clone())
    }
}

impl TunFd {
    fn new(fd: OwnedFd) -> Result<TunFd> {
        set_nonblocking(fd.as_raw_fd()).map_err(|e| {
            Error::platform(format!("Could not set the TUN device as non-blocking: {e}"))
        })?;

        let fd = AsyncFd::with_interest(fd, Interest::READABLE | Interest::WRITABLE)
            .map_err(|e| Error::platform(format!("Could not register the TUN device: {e}")))?;

        let has_pi = has_packet_info(fd.get_ref().as_raw_fd());

        Ok(TunFd {
            fd,
            has_pi,
            is_stalled: AtomicBool::new(false),
        })
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.fd.try_io(Interest::READABLE, |fd| {
            read_packet(fd.as_raw_fd(), buf, self.has_pi)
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

    fn try_write(&self, pkt: &[u8]) -> io::Result<()> {
        self.fd.try_io(Interest::WRITABLE, |fd| {
            write_packet(fd.as_raw_fd(), pkt, self.has_pi)
        })
    }

    async fn write(&self, pkt: &[u8]) -> io::Result<()> {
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

impl TunIO {
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TunIO::Fd(fd) => fd.try_read(buf),
            TunIO::Flow(flow) => flow
                .try_read(buf)
                .ok_or_else(|| io::ErrorKind::WouldBlock.into()),
        }
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TunIO::Fd(fd) => fd.read(buf).await,
            TunIO::Flow(flow) => Ok(flow.read(buf).await),
        }
    }
}

impl Tun {
    pub fn new(fd: OwnedFd, stats: Arc<Stats>) -> Result<Tun> {
        Ok(Tun::from_io(TunIO::Fd(TunFd::new(fd)?), stats))
    }

    pub fn from_flow(flow: Arc<Flow>, stats: Arc<Stats>) -> Tun {
        Tun::from_io(TunIO::Flow(flow), stats)
    }

    fn from_io(io: TunIO, stats: Arc<Stats>) -> Tun {
        let id = 1;
        let (dev_tx, _) = watch::channel(Some(Arc::new(TunDev { id, io })));
        let (failed_tx, _) = watch::channel(0);

        Tun::from_inner(Arc::new(TunInner {
            dev_tx,
            failed_tx,
            cur_id: AtomicU64::new(id),
            stats,
        }))
    }

    fn from_inner(inner: Arc<TunInner>) -> Tun {
        let mut dev_rx = inner.dev_tx.subscribe();
        dev_rx.mark_changed();

        Tun {
            inner,
            dev_rx,
            cur: None,
            failed_id: 0,
        }
    }

    pub fn swap(&self, fd: OwnedFd) -> Result<()> {
        let id = self.inner.cur_id.load(Ordering::Acquire) + 1;
        let dev = Arc::new(TunDev {
            id,
            io: TunIO::Fd(TunFd::new(fd)?),
        });

        let mut ret = Ok(());
        self.inner.dev_tx.send_modify(|cur| {
            if cur.is_none() {
                ret = Err(Error::invalid_state("The TUN device is closed"));
                return;
            }
            self.inner.cur_id.store(id, Ordering::Release);
            *cur = Some(dev);
        });

        ret
    }

    pub fn close(&self) {
        self.inner.dev_tx.send_replace(None);
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.inner.stats
    }

    // wait_failed waits until the current file descriptor is no longer usable
    // (e.g. the interface has been removed).
    pub async fn wait_failed(&self) {
        let mut rx = self.inner.failed_tx.subscribe();
        let is_closed = rx
            .wait_for(|id| *id != 0 && *id == self.inner.cur_id.load(Ordering::Acquire))
            .await
            .is_err();
        if is_closed {
            std::future::pending::<()>().await;
        }
    }

    fn set_failed(&mut self, id: u64, err: Option<io::Error>) {
        match err {
            Some(err) => warn!("Could not read from the TUN device: {err}"),
            None => warn!("The TUN device has been closed"),
        }

        self.failed_id = id;
        self.inner.set_failed(id);
    }

    // get_current returns the current device unless it has failed.
    fn get_current(&mut self) -> io::Result<Option<Arc<TunDev>>> {
        if self.dev_rx.has_changed().map_err(|_| get_closed_err())? {
            self.cur = self.dev_rx.borrow_and_update().clone();
        }

        match &self.cur {
            None => Err(get_closed_err()),
            Some(cur) if cur.id == self.failed_id => Ok(None),
            Some(cur) => Ok(Some(cur.clone())),
        }
    }

    // read reads a single packet from the TUN interface. It only fails once
    // the TUN interface is closed.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(cur) = self.get_current()? else {
                self.dev_rx.changed().await.map_err(|_| get_closed_err())?;
                self.dev_rx.mark_changed();
                continue;
            };

            tokio::select! {
                res = cur.io.read(buf) => match res {
                    Ok(n) if n > 0 => {
                        self.inner.stats.add_tx(n);
                        return Ok(n);
                    }
                    Ok(_) => self.set_failed(cur.id, None),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => self.set_failed(cur.id, Some(e)),
                },
                res = self.dev_rx.changed() => {
                    res.map_err(|_| get_closed_err())?;
                    self.dev_rx.mark_changed();
                }
            }
        }
    }

    // try_read returns None whenever there is no packet to read right now.
    pub fn try_read(&mut self, buf: &mut [u8]) -> Option<usize> {
        let cur = self.get_current().ok()??;

        match cur.io.try_read(buf) {
            Ok(n) if n > 0 => {
                self.inner.stats.add_tx(n);
                Some(n)
            }
            _ => None,
        }
    }

    // write writes the packets given their lengths to the TUN interface. The
    // packets that cannot be written are dropped.
    pub async fn write<T: AsRef<[u8]>>(&self, pkts: &[(T, usize)]) -> io::Result<()> {
        let Some(cur) = self.inner.dev_tx.borrow().clone() else {
            return Err(get_closed_err());
        };

        let stats = &self.inner.stats;

        match &cur.io {
            TunIO::Fd(fd) => {
                for (pkt, len) in pkts {
                    match fd.write(&pkt.as_ref()[..*len]).await {
                        Ok(()) => stats.add_rx(*len),
                        Err(e) => {
                            stats.add_rx_dropped(1);
                            debug!("Could not write to the TUN device: {e}");

                            if is_closed_err(&e) && self.inner.set_failed(cur.id) {
                                warn!("The TUN device no longer accepts packets: {e}");
                            }
                        }
                    }
                }
            }
            TunIO::Flow(flow) => match flow.write(pkts) {
                Ok(()) => pkts.iter().for_each(|(_, len)| stats.add_rx(*len)),
                Err(_) => return Err(get_closed_err()),
            },
        }

        Ok(())
    }
}

fn is_closed_err(err: &io::Error) -> bool {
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

fn get_closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "The TUN device is closed")
}

// IpPacket is the validated header of an IP packet. Its length can be smaller
// than that of the buffer since the packets can be padded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub len: usize,
}

impl IpPacket {
    pub fn parse(pkt: &[u8]) -> Option<IpPacket> {
        let ret = match get_ip_version(pkt)? {
            IPV4_VERSION => {
                let hdr = pkt.get(..IPV4_HDR_LEN)?;
                let hdr_len = ((hdr[0] & 0x0f) as usize) * 4;
                let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                if hdr_len < IPV4_HDR_LEN || len < hdr_len {
                    return None;
                }

                IpPacket {
                    src: Ipv4Addr::from(<[u8; 4]>::try_from(&hdr[12..16]).ok()?).into(),
                    dst: Ipv4Addr::from(<[u8; 4]>::try_from(&hdr[16..20]).ok()?).into(),
                    len,
                }
            }
            _ => {
                let hdr = pkt.get(..IPV6_HDR_LEN)?;

                IpPacket {
                    src: Ipv6Addr::from(<[u8; 16]>::try_from(&hdr[8..24]).ok()?).into(),
                    dst: Ipv6Addr::from(<[u8; 16]>::try_from(&hdr[24..40]).ok()?).into(),
                    len: IPV6_HDR_LEN + u16::from_be_bytes([hdr[4], hdr[5]]) as usize,
                }
            }
        };

        if ret.len > pkt.len() {
            return None;
        }

        Some(ret)
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn has_packet_info(fd: RawFd) -> bool {
    darwin::is_utun(fd)
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn has_packet_info(_fd: RawFd) -> bool {
    false
}

fn get_ip_version(pkt: &[u8]) -> Option<u8> {
    match pkt.first()? >> 4 {
        IPV4_VERSION => Some(IPV4_VERSION),
        IPV6_VERSION => Some(IPV6_VERSION),
        _ => None,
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

    #[test]
    fn test_parse_ip_packet() {
        let mut v4 = [0u8; 24];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&20u16.to_be_bytes());
        v4[12..16].copy_from_slice(&[10, 1, 2, 4]);
        v4[16..20].copy_from_slice(&[10, 1, 2, 3]);
        let ret = IpPacket {
            src: "10.1.2.4".parse().unwrap(),
            dst: "10.1.2.3".parse().unwrap(),
            len: 20,
        };
        assert_eq!(IpPacket::parse(&v4), Some(ret));
        assert_eq!(IpPacket::parse(&v4[..20]), Some(ret));
        assert_eq!(IpPacket::parse(&v4[..19]), None);

        for (idx, val) in [(0, 0x40), (0, 0x46), (3, 19), (3, 25)] {
            let mut pkt = v4;
            pkt[idx] = val;
            assert_eq!(IpPacket::parse(&pkt), None, "{idx} {val}");
        }

        let mut v6 = [0u8; 48];
        v6[0] = 0x60;
        v6[5] = 8;
        v6[8..24].copy_from_slice(&"fdee::2".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(&"fdee::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            IpPacket::parse(&v6),
            Some(IpPacket {
                src: "fdee::2".parse().unwrap(),
                dst: "fdee::1".parse().unwrap(),
                len: 48,
            })
        );
        assert_eq!(IpPacket::parse(&v6[..47]), None);
        assert_eq!(IpPacket::parse(&v6[..39]), None);

        assert_eq!(IpPacket::parse(&[0x10; 40]), None);
        assert_eq!(IpPacket::parse(&[]), None);
    }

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
