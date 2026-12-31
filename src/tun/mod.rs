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
#[cfg(unix)]
mod fd;
mod flow;
#[cfg(windows)]
mod wintun;

#[cfg(target_os = "macos")]
pub use darwin::create_utun;
#[cfg(unix)]
pub use fd::TunHandle;
pub use flow::Flow;
#[cfg(windows)]
pub use wintun::TunHandle;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;
use tracing::{debug, warn};

#[cfg(unix)]
use fd::{OSTun, is_closed_err};
#[cfg(windows)]
use wintun::{OSTun, is_closed_err};

use crate::errors::{Error, Result};
use crate::stats::Stats;

// PACKET_BUF_SIZE is enough for the largest supported MTU.
pub const PACKET_BUF_SIZE: usize = 2048;

const IPV4_VERSION: u8 = 4;
const IPV6_VERSION: u8 = 6;

const IPV4_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;

pub const MAX_WRITE_PACKETS: usize = 64;

enum TunIO {
    OS(OSTun),
    Flow(Arc<Flow>),
    Released,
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

// Tun is a TUN interface whose handle can be swapped whenever the host
// establishes the tunnel interface again (e.g. VpnService.Builder on Android
// creates a new interface upon every reconfiguration). Every reader keeps its
// own view of the current handle.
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

impl TunIO {
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TunIO::OS(tun) => tun.try_read(buf),
            TunIO::Flow(flow) => flow
                .try_read(buf)
                .ok_or_else(|| io::ErrorKind::WouldBlock.into()),
            TunIO::Released => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TunIO::OS(tun) => tun.read(buf).await,
            TunIO::Flow(flow) => Ok(flow.read(buf).await),
            TunIO::Released => std::future::pending().await,
        }
    }
}

impl Tun {
    pub fn new(handle: TunHandle, stats: Arc<Stats>) -> Result<Tun> {
        Ok(Tun::from_io(TunIO::OS(OSTun::new(handle)?), stats))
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

    pub fn swap(&self, handle: TunHandle) -> Result<()> {
        let id = self.inner.cur_id.load(Ordering::Acquire) + 1;
        let dev = Arc::new(TunDev {
            id,
            io: TunIO::OS(OSTun::new(handle)?),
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

    pub fn release(&self) {
        self.inner.dev_tx.send_if_modified(|cur| match cur {
            Some(dev) => {
                *cur = Some(Arc::new(TunDev {
                    id: dev.id,
                    io: TunIO::Released,
                }));
                true
            }
            None => false,
        });
    }

    pub fn close(&self) {
        self.inner.dev_tx.send_replace(None);
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.inner.stats
    }

    // wait_failed waits until the current device is no longer usable (e.g. the
    // interface has been removed).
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
            TunIO::OS(tun) => {
                for (pkt, len) in pkts {
                    match tun.write(&pkt.as_ref()[..*len]).await {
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
            TunIO::Released => stats.add_rx_dropped(pkts.len() as u64),
        }

        Ok(())
    }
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

fn get_ip_version(pkt: &[u8]) -> Option<u8> {
    match pkt.first()? >> 4 {
        IPV4_VERSION => Some(IPV4_VERSION),
        IPV6_VERSION => Some(IPV6_VERSION),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
