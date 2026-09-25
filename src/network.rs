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

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

const RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkState {
    pub is_available: bool,
    pub id: String,
    pub generation: u64,
}

impl Default for NetworkState {
    fn default() -> Self {
        NetworkState {
            is_available: true,
            id: String::new(),
            generation: 0,
        }
    }
}

#[derive(Clone)]
pub struct NetworkWatcher {
    rx: watch::Receiver<NetworkState>,
}

impl NetworkWatcher {
    pub fn new(rx: watch::Receiver<NetworkState>) -> NetworkWatcher {
        NetworkWatcher { rx }
    }

    pub fn get_generation(&self) -> u64 {
        self.rx.borrow().generation
    }

    pub async fn changed(&mut self) -> Option<NetworkState> {
        self.rx.changed().await.ok()?;
        Some(self.rx.borrow_and_update().clone())
    }

    pub async fn wait_available(&mut self) {
        let _ = self.rx.wait_for(|s| s.is_available).await;
    }

    // wait_reconnect waits for the backoff of the given attempt while the
    // network is available. It returns early whenever the underlying network
    // changes.
    pub async fn wait_reconnect(&mut self, attempt: u32) {
        let generation = self.rx.borrow_and_update().generation;
        let sleep = tokio::time::sleep(get_reconnect_backoff(attempt));
        tokio::pin!(sleep);

        loop {
            let is_available = self.rx.borrow().is_available;

            tokio::select! {
                _ = &mut sleep, if is_available => return,
                res = self.rx.changed() => {
                    if res.is_err() {
                        return;
                    }

                    let st = self.rx.borrow_and_update();
                    if st.is_available && st.generation != generation {
                        return;
                    }
                }
            }
        }
    }
}

pub fn get_reconnect_backoff(attempt: u32) -> Duration {
    let ret = RECONNECT_BACKOFF_MIN
        .saturating_mul(1 << attempt.saturating_sub(1).min(5))
        .min(RECONNECT_BACKOFF_MAX);

    let jitter_max = (ret / 2).min(RECONNECT_BACKOFF_MAX.saturating_sub(ret));
    if jitter_max.is_zero() {
        return ret;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);

    ret + Duration::from_millis(nanos % (jitter_max.as_millis() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_reconnect_backoff() {
        for attempt in 0..20 {
            let ret = get_reconnect_backoff(attempt);
            assert!(ret >= RECONNECT_BACKOFF_MIN, "{attempt}");
            assert!(ret <= RECONNECT_BACKOFF_MAX, "{attempt}");
        }

        assert!(get_reconnect_backoff(1) < Duration::from_millis(1500));
        assert_eq!(get_reconnect_backoff(10), RECONNECT_BACKOFF_MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn test_wait_reconnect() {
        let (tx, rx) = watch::channel(NetworkState::default());
        let mut w = NetworkWatcher::new(rx);

        let start = tokio::time::Instant::now();
        w.wait_reconnect(1).await;
        assert!(start.elapsed() >= RECONNECT_BACKOFF_MIN);

        tx.send_modify(|s| {
            s.is_available = false;
            s.generation += 1;
        });

        let handle = tokio::spawn({
            let mut w = w.clone();
            async move { w.wait_reconnect(10).await }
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
