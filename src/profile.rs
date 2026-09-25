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
    pub quic_receive_window: u32,
    pub quic_stream_receive_window: u32,
    pub quic_send_window: u64,
    pub quic_datagram_receive_buffer_size: usize,
    pub quic_datagram_send_buffer_size: usize,
}

const KB: usize = 1024;
const MB: usize = 1024 * KB;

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

    fn constrained() -> Profile {
        Profile {
            worker_threads: 2,
            udp_buffer_size: None,
            quic_receive_window: (256 * KB) as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: (256 * KB) as u64,
            quic_datagram_receive_buffer_size: 256 * KB,
            quic_datagram_send_buffer_size: 256 * KB,
        }
    }

    fn mobile() -> Profile {
        Profile {
            worker_threads: 2,
            udp_buffer_size: None,
            quic_receive_window: MB as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: MB as u64,
            quic_datagram_receive_buffer_size: MB,
            quic_datagram_send_buffer_size: MB,
        }
    }

    fn desktop() -> Profile {
        Profile {
            worker_threads: std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2),
            udp_buffer_size: Some(4 * MB),
            quic_receive_window: (4 * MB) as u32,
            quic_stream_receive_window: (16 * KB) as u32,
            quic_send_window: (4 * MB) as u64,
            quic_datagram_receive_buffer_size: 2 * MB,
            quic_datagram_send_buffer_size: 2 * MB,
        }
    }
}
