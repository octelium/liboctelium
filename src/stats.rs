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

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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

    pub fn get(&self) -> Snapshot {
        Snapshot {
            state: self.state.load(Ordering::Relaxed),
            gateways: self.gateways.load(Ordering::Relaxed),
            connected_gateways: self.connected_gateways.load(Ordering::Relaxed),
            revision: self.revision.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_dropped_packets: self.tx_dropped_packets.load(Ordering::Relaxed),
            rx_dropped_packets: self.rx_dropped_packets.load(Ordering::Relaxed),
        }
    }
}
