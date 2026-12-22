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

use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use tokio::sync::watch;

const RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkState {
    pub is_available: bool,
    pub id: String,
    // Generation is incremented whenever the network changes.
    pub generation: u64,
    // Checks is incremented whenever the host reports the same network again.
    pub checks: u64,
}

impl Default for NetworkState {
    fn default() -> Self {
        NetworkState {
            is_available: true,
            id: String::new(),
            generation: 0,
            checks: 0,
        }
    }
}

// wait_reconnect waits for the given backoff while the network is available. It
// returns early whenever the host reports the network.
pub async fn wait_reconnect(rx: &mut watch::Receiver<NetworkState>, backoff: Duration) {
    let cur = rx.borrow_and_update().clone();
    let sleep = tokio::time::sleep(backoff);
    tokio::pin!(sleep);

    loop {
        let is_available = rx.borrow().is_available;

        tokio::select! {
            _ = &mut sleep, if is_available => return,
            res = rx.changed() => {
                if res.is_err() {
                    return;
                }

                let st = rx.borrow_and_update();
                if st.is_available && *st != cur {
                    return;
                }
            }
        }
    }
}

pub fn get_reconnect_backoff(attempt: u32) -> Duration {
    get_backoff(attempt, RECONNECT_BACKOFF_MIN, RECONNECT_BACKOFF_MAX)
}

// get_backoff returns the exponential backoff of the given attempt along with
// a random jitter that is up to half of it.
pub fn get_backoff(attempt: u32, min: Duration, max: Duration) -> Duration {
    let ret = min
        .saturating_mul(1 << attempt.saturating_sub(1).min(16))
        .min(max);

    ret + get_jitter(ret / 2)
}

fn get_jitter(max: Duration) -> Duration {
    let rnd = RandomState::new().hash_one(0u8);
    Duration::from_millis(rnd % (max.as_millis() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_reconnect_backoff() {
        for attempt in 0..20 {
            let ret = get_reconnect_backoff(attempt);
            assert!(ret >= RECONNECT_BACKOFF_MIN, "{attempt}");
            assert!(ret < RECONNECT_BACKOFF_MAX * 3 / 2, "{attempt}");
        }

        assert!(get_reconnect_backoff(1) < Duration::from_millis(1500));
        assert!(get_reconnect_backoff(10) >= RECONNECT_BACKOFF_MAX);
        assert!((0..20).any(|_| get_reconnect_backoff(10) != get_reconnect_backoff(10)));
    }

    #[tokio::test(start_paused = true)]
    async fn test_wait_reconnect() {
        let (tx, mut rx) = watch::channel(NetworkState::default());

        let start = tokio::time::Instant::now();
        wait_reconnect(&mut rx, get_reconnect_backoff(1)).await;
        assert!(start.elapsed() >= RECONNECT_BACKOFF_MIN);

        tx.send_modify(|s| {
            s.is_available = false;
            s.generation += 1;
        });

        let handle = tokio::spawn({
            let mut rx = rx.clone();
            async move { wait_reconnect(&mut rx, get_reconnect_backoff(10)).await }
        });

        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(!handle.is_finished());

        tx.send_modify(|s| {
            s.is_available = true;
            s.generation += 1;
        });

        handle.await.unwrap();
    }
}
