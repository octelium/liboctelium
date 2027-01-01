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

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::sync::Notify;
use tracing::debug;

use super::PACKET_BUF_SIZE;
use crate::abi::octelium_packet_t;
use crate::errors::Result;
use crate::host::{Host, lock};
use crate::stats::Stats;

const READ_AHEAD: usize = 32;
const MAX_PACKETS: usize = 512;
const EMPTY_READ_DELAY: Duration = Duration::from_millis(10);

pub struct Flow {
    host: Arc<Host>,
    stats: Arc<Stats>,
    queue: Mutex<FlowQueue>,
    readable: Notify,
    writing: Mutex<()>,
}

#[derive(Default)]
struct FlowQueue {
    buf: BytesMut,
    lens: VecDeque<usize>,
    is_reading: bool,
}

impl FlowQueue {
    fn is_idle(&self) -> bool {
        !self.is_reading && self.lens.is_empty()
    }
}

impl Flow {
    pub fn new(host: Arc<Host>, stats: Arc<Stats>) -> Arc<Flow> {
        Arc::new(Flow {
            host,
            stats,
            queue: Mutex::new(FlowQueue::default()),
            readable: Notify::new(),
            writing: Mutex::new(()),
        })
    }

    pub fn push<'a>(&self, pkts: impl Iterator<Item = &'a [u8]>) {
        {
            let mut queue = lock(&self.queue);
            queue.is_reading = false;

            for pkt in pkts {
                if pkt.is_empty() || pkt.len() > PACKET_BUF_SIZE || queue.lens.len() >= MAX_PACKETS
                {
                    self.stats.add_tx(pkt.len());
                    self.stats.add_tx_dropped(1);
                    continue;
                }

                queue.buf.extend_from_slice(pkt);
                queue.lens.push_back(pkt.len());
            }
        }

        self.readable.notify_one();
    }

    pub fn try_read(&self, buf: &mut [u8]) -> Option<usize> {
        let (ret, needs_read) = {
            let mut queue = lock(&self.queue);

            let ret = queue.lens.pop_front().map(|len| {
                let n = len.min(buf.len());
                buf[..n].copy_from_slice(&queue.buf[..n]);
                queue.buf.advance(len);
                n
            });

            let needs_read = !queue.is_reading && queue.lens.len() < READ_AHEAD;
            queue.is_reading |= needs_read;

            (ret, needs_read)
        };

        if needs_read && let Err(err) = self.host.read_packets() {
            debug!("Could not read from the packet flow: {err}");
        }

        ret
    }

    pub async fn read(&self, buf: &mut [u8]) -> usize {
        loop {
            if let Some(ret) = self.try_read(buf) {
                return ret;
            }

            self.readable.notified().await;

            if lock(&self.queue).is_idle() {
                tokio::time::sleep(EMPTY_READ_DELAY).await;
            }
        }
    }

    pub fn write<T: AsRef<[u8]>>(&self, pkts: &[(T, usize)]) -> Result<()> {
        let pkts: Vec<octelium_packet_t> = pkts
            .iter()
            .map(|(pkt, len)| octelium_packet_t {
                data: pkt.as_ref().as_ptr(),
                len: *len,
            })
            .collect();

        let _guard = lock(&self.writing);
        self.host.write_packets(&pkts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use crate::host::FlowCallbacks;
    use crate::host::tests::new_flow_host;

    #[derive(Default)]
    struct TestFlow {
        reads: AtomicUsize,
        written: Mutex<Vec<Vec<Vec<u8>>>>,
    }

    unsafe extern "C" fn read_packets(ctx: *mut c_void) {
        let flow = unsafe { &*(ctx as *const TestFlow) };
        flow.reads.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn write_packets(
        ctx: *mut c_void,
        pkts: *const octelium_packet_t,
        pkts_len: usize,
    ) {
        let flow = unsafe { &*(ctx as *const TestFlow) };
        let pkts = unsafe { std::slice::from_raw_parts(pkts, pkts_len) }
            .iter()
            .map(|pkt| unsafe { std::slice::from_raw_parts(pkt.data, pkt.len) }.to_vec())
            .collect();
        lock(&flow.written).push(pkts);
    }

    fn new_flow(ctx: &TestFlow) -> (Arc<Host>, Arc<Flow>, Arc<Stats>) {
        let host = new_flow_host(
            ctx as *const TestFlow as *mut c_void,
            FlowCallbacks {
                read_packets,
                write_packets,
            },
        );
        let stats = Arc::new(Stats::default());
        let flow = Flow::new(host.clone(), stats.clone());

        (host, flow, stats)
    }

    #[test]
    fn test_flow_read() {
        let ctx = TestFlow::default();
        let (_host, flow, stats) = new_flow(&ctx);
        let mut buf = [0u8; PACKET_BUF_SIZE];

        assert_eq!(flow.try_read(&mut buf), None);
        assert_eq!(flow.try_read(&mut buf), None);
        assert_eq!(ctx.reads.load(Ordering::SeqCst), 1);

        let pkts: Vec<Vec<u8>> = (0..READ_AHEAD + 2).map(|i| vec![i as u8; i + 1]).collect();
        flow.push(pkts.iter().map(|pkt| pkt.as_slice()));

        for (i, pkt) in pkts.iter().enumerate() {
            assert_eq!(flow.try_read(&mut buf), Some(pkt.len()));
            assert_eq!(&buf[..pkt.len()], pkt);
            assert_eq!(
                ctx.reads.load(Ordering::SeqCst),
                if i < 2 { 1 } else { 2 },
                "{i}"
            );
        }

        flow.push(std::iter::empty());
        assert_eq!(flow.try_read(&mut buf), None);
        assert_eq!(ctx.reads.load(Ordering::SeqCst), 3);

        let large = [0u8; PACKET_BUF_SIZE + 1];
        flow.push([&large[..], &[], &[1]].into_iter());
        assert_eq!(flow.try_read(&mut buf), Some(1));
        assert_eq!(stats.get().tx_dropped_packets, 2);

        flow.push(std::iter::repeat_n(&[1u8][..], MAX_PACKETS + 3));
        assert_eq!(lock(&flow.queue).lens.len(), MAX_PACKETS);
        assert_eq!(stats.get().tx_dropped_packets, 5);
    }

    #[tokio::test]
    async fn test_flow_wait() {
        let ctx = TestFlow::default();
        let (_host, flow, _) = new_flow(&ctx);

        let reader = tokio::spawn({
            let flow = flow.clone();
            async move {
                let mut buf = [0u8; PACKET_BUF_SIZE];
                let n = flow.read(&mut buf).await;
                buf[..n].to_vec()
            }
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        flow.push(std::iter::empty());
        tokio::time::sleep(Duration::from_millis(20)).await;
        flow.push([&[1u8, 2][..]].into_iter());

        let ret = tokio::time::timeout(Duration::from_secs(5), reader).await;
        assert_eq!(ret.unwrap().unwrap(), [1, 2]);
    }

    #[tokio::test]
    async fn test_flow_empty_reads() {
        let ctx = TestFlow::default();
        let (_host, flow, _) = new_flow(&ctx);

        let reader = tokio::spawn({
            let flow = flow.clone();
            async move { flow.read(&mut [0u8; PACKET_BUF_SIZE]).await }
        });

        let at = Instant::now();
        while at.elapsed() < EMPTY_READ_DELAY * 10 {
            flow.push(std::iter::empty());
            tokio::task::yield_now().await;
        }

        let reads = ctx.reads.load(Ordering::SeqCst) as u32;
        assert!(reads > 1);
        assert!(EMPTY_READ_DELAY * (reads - 1) <= at.elapsed(), "{reads}");

        flow.push([&[1u8, 2][..]].into_iter());
        let ret = tokio::time::timeout(Duration::from_secs(5), reader).await;
        assert_eq!(ret.unwrap().unwrap(), 2);
    }

    #[test]
    fn test_flow_write() {
        let ctx = TestFlow::default();
        let (host, flow, _) = new_flow(&ctx);

        flow.write(&[(vec![1u8, 2, 0], 2), (vec![3], 1)]).unwrap();
        assert_eq!(*lock(&ctx.written), [vec![vec![1, 2], vec![3]]]);

        host.close();
        assert!(flow.write(&[(vec![1u8], 1)]).is_err());
        assert_eq!(lock(&ctx.written).len(), 1);
    }
}
