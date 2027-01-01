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

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::host::lock;

type CountersFn = Box<dyn Fn() -> Option<Counters> + Send>;

#[derive(Default)]
pub struct Stats {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_dropped_packets: AtomicU64,
    rx_dropped_packets: AtomicU64,
    revision: AtomicU64,
    state: AtomicU32,
    gateways: AtomicU32,
    connected_gateways: AtomicU32,
    source: Mutex<Option<Source>>,
}

struct Source {
    get: CountersFn,
    cur: Counters,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_dropped_packets: u64,
    pub rx_dropped_packets: u64,
}

impl Source {
    fn read(&mut self) -> Counters {
        if let Some(cur) = (self.get)() {
            self.cur = cur;
        }
        self.cur
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub state: u32,
    pub gateways: u32,
    pub connected_gateways: u32,
    pub revision: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_dropped_packets: u64,
    pub rx_dropped_packets: u64,
}

impl Stats {
    pub fn add_tx(&self, n: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn add_rx(&self, n: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn add_tx_dropped(&self, n: u64) {
        self.tx_dropped_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_rx_dropped(&self, n: u64) {
        self.rx_dropped_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn set_state(&self, state: u32, revision: u64) {
        self.state.store(state, Ordering::Relaxed);
        self.revision.store(revision, Ordering::Relaxed);
    }

    pub fn set_gateways(&self, gateways: u32, connected_gateways: u32) {
        self.gateways.store(gateways, Ordering::Relaxed);
        self.connected_gateways
            .store(connected_gateways, Ordering::Relaxed);
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn set_source(&self, get: Option<CountersFn>) {
        let mut source = lock(&self.source);

        if let Some(mut source) = source.take() {
            let cur = source.read();
            for (counter, n) in [
                (&self.tx_packets, cur.tx_packets),
                (&self.tx_bytes, cur.tx_bytes),
                (&self.rx_packets, cur.rx_packets),
                (&self.rx_bytes, cur.rx_bytes),
                (&self.tx_dropped_packets, cur.tx_dropped_packets),
                (&self.rx_dropped_packets, cur.rx_dropped_packets),
            ] {
                counter.fetch_add(n, Ordering::Relaxed);
            }
        }

        *source = get.map(|get| Source {
            get,
            cur: Counters::default(),
        });
    }

    pub fn get(&self) -> Snapshot {
        let mut source = lock(&self.source);
        let cur = source.as_mut().map(|s| s.read()).unwrap_or_default();

        Snapshot {
            state: self.state.load(Ordering::Relaxed),
            gateways: self.gateways.load(Ordering::Relaxed),
            connected_gateways: self.connected_gateways.load(Ordering::Relaxed),
            revision: self.revision.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed) + cur.tx_packets,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed) + cur.tx_bytes,
            rx_packets: self.rx_packets.load(Ordering::Relaxed) + cur.rx_packets,
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed) + cur.rx_bytes,
            tx_dropped_packets: self.tx_dropped_packets.load(Ordering::Relaxed)
                + cur.tx_dropped_packets,
            rx_dropped_packets: self.rx_dropped_packets.load(Ordering::Relaxed)
                + cur.rx_dropped_packets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    #[test]
    fn test_source() {
        let stats = Stats::default();
        stats.add_tx(10);
        stats.add_rx_dropped(1);

        let cur = Arc::new(Mutex::new(None));
        let get: CountersFn = Box::new({
            let cur = cur.clone();
            move || *lock(&cur)
        });
        stats.set_source(Some(get));
        assert_eq!(stats.get().tx_packets, 1);

        *lock(&cur) = Some(Counters {
            tx_packets: 2,
            tx_bytes: 20,
            rx_packets: 3,
            rx_bytes: 30,
            tx_dropped_packets: 4,
            rx_dropped_packets: 5,
        });
        let ret = Snapshot {
            tx_packets: 3,
            tx_bytes: 30,
            rx_packets: 3,
            rx_bytes: 30,
            tx_dropped_packets: 4,
            rx_dropped_packets: 6,
            ..Default::default()
        };
        assert_eq!(stats.get(), ret);

        *lock(&cur) = None;
        assert_eq!(stats.get(), ret);
        stats.set_source(None);
        assert_eq!(stats.get(), ret);

        stats.add_tx(10);
        assert_eq!(stats.get().tx_packets, 4);
    }
}
