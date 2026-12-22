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

use std::time::Duration;

#[cfg(any(target_os = "ios", target_os = "macos"))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(not(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android"
)))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;

// now returns the monotonic time that, unlike std::time::Instant, also
// includes the time during which the device is suspended.
pub fn now() -> Duration {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(CLOCK_ID, &mut ts) } != 0 {
        return Duration::ZERO;
    }

    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

// SuspendDetector measures for how long the device has been suspended.
pub struct SuspendDetector {
    total: Duration,
    awake: std::time::Instant,
}

impl SuspendDetector {
    pub fn new() -> SuspendDetector {
        SuspendDetector {
            total: now(),
            awake: std::time::Instant::now(),
        }
    }

    // check returns the time during which the device has been suspended since
    // the last check.
    pub fn check(&mut self) -> Duration {
        let total = now();
        let awake = std::time::Instant::now();

        let ret = total
            .saturating_sub(self.total)
            .saturating_sub(awake.saturating_duration_since(self.awake));

        self.total = total;
        self.awake = awake;

        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_now() {
        let a = now();
        std::thread::sleep(Duration::from_millis(5));
        let b = now();
        assert!(b - a >= Duration::from_millis(5));
    }

    #[test]
    fn test_suspend_detector() {
        let mut d = SuspendDetector::new();
        std::thread::sleep(Duration::from_millis(20));
        assert!(d.check() < Duration::from_millis(10));

        d.total = d.total.saturating_sub(Duration::from_secs(60));
        let ret = d.check();
        assert!(ret > Duration::from_secs(59), "{ret:?}");
        assert!(d.check() < Duration::from_millis(10));
    }
}
