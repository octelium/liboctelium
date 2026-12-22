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

// Profile is the set of the internal resource limits of the tunnel. The iOS
// packet tunnel providers have a tight memory limit and the whole process
// including the host must fit within it.
#[derive(Clone, Debug)]
pub struct Profile {
    pub worker_threads: usize,
    pub udp_buffer_size: Option<usize>,
    // The number of the UDP receive buffers. Every buffer can hold multiple
    // coalesced datagrams on the platforms that support it.
    pub udp_recv_buffers: usize,
    // The number of the pooled packet buffers. It also limits the number of the
    // packets that are queued for all the WireGuard peers.
    pub packet_pool_size: usize,
    // The number of the packets that are queued per WireGuard peer until its
    // handshake completes.
    pub wg_queue_size: usize,
    pub quic_read_buffer_size: usize,
    pub quic_receive_window: u32,
    pub quic_stream_receive_window: u32,
    pub quic_send_window: u64,
    // The sizes of the datagram buffers of a single Gateway and of all the
    // Gateways combined.
    pub quic_datagram_buffer_size: usize,
    pub quic_datagram_buffer_total_size: usize,
}

const KB: usize = 1024;
const MB: usize = 1024 * KB;

const QUIC_DATAGRAM_BUFFER_SIZE_MIN: usize = 32 * KB;

impl Profile {
    pub fn get() -> Profile {
        if cfg!(target_os = "ios") {
            Profile::constrained()
        } else if cfg!(target_os = "android") {
            Profile::mobile()
        } else {
            Profile::desktop()
        }
    }

    pub fn get_quic_datagram_buffer_size(&self, gateways: usize) -> usize {
        (self.quic_datagram_buffer_total_size / gateways.max(1)).clamp(
            QUIC_DATAGRAM_BUFFER_SIZE_MIN,
            self.quic_datagram_buffer_size,
        )
    }

    fn constrained() -> Profile {
        Profile {
            worker_threads: 1,
            udp_buffer_size: None,
            udp_recv_buffers: 1,
            packet_pool_size: 64,
            wg_queue_size: 16,
            quic_read_buffer_size: 16 * KB,
            quic_receive_window: (64 * KB) as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: (64 * KB) as u64,
            quic_datagram_buffer_size: 256 * KB,
            quic_datagram_buffer_total_size: MB,
        }
    }

    fn mobile() -> Profile {
        Profile {
            worker_threads: 2,
            udp_buffer_size: Some(MB),
            udp_recv_buffers: 4,
            packet_pool_size: 256,
            wg_queue_size: 32,
            quic_read_buffer_size: 64 * KB,
            quic_receive_window: (64 * KB) as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: (64 * KB) as u64,
            quic_datagram_buffer_size: MB,
            quic_datagram_buffer_total_size: 8 * MB,
        }
    }

    fn desktop() -> Profile {
        Profile {
            worker_threads: std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2),
            udp_buffer_size: Some(4 * MB),
            udp_recv_buffers: 8,
            packet_pool_size: 1024,
            wg_queue_size: 128,
            quic_read_buffer_size: 64 * KB,
            quic_receive_window: (64 * KB) as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: (64 * KB) as u64,
            quic_datagram_buffer_size: 2 * MB,
            quic_datagram_buffer_total_size: 64 * MB,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_quic_datagram_buffer_size() {
        let p = Profile::constrained();
        assert_eq!(p.get_quic_datagram_buffer_size(0), 256 * KB);
        assert_eq!(p.get_quic_datagram_buffer_size(1), 256 * KB);
        assert_eq!(p.get_quic_datagram_buffer_size(8), 128 * KB);
        assert_eq!(p.get_quic_datagram_buffer_size(256), 32 * KB);
    }
}
