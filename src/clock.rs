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

#[cfg(windows)]
use windows_sys::Win32::Media::{TIMERR_NOERROR, timeBeginPeriod, timeEndPeriod};
#[cfg(windows)]
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTimePrecise, QueryUnbiasedInterruptTimePrecise,
};

#[cfg(any(target_os = "ios", target_os = "macos"))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(all(
    unix,
    not(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "linux",
        target_os = "android"
    ))
))]
const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;

#[cfg(any(target_os = "ios", target_os = "macos"))]
const AWAKE_CLOCK_ID: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
#[cfg(all(unix, not(any(target_os = "ios", target_os = "macos"))))]
const AWAKE_CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;

// now returns the monotonic time that, unlike std::time::Instant on most of the
// platforms, also includes the time during which the device is suspended.
#[cfg(unix)]
pub fn now() -> Duration {
    get_time(CLOCK_ID)
}

#[cfg(windows)]
pub fn now() -> Duration {
    get_time(QueryInterruptTimePrecise)
}

#[cfg(unix)]
fn get_awake_time() -> Duration {
    get_time(AWAKE_CLOCK_ID)
}

#[cfg(windows)]
fn get_awake_time() -> Duration {
    get_time(QueryUnbiasedInterruptTimePrecise)
}

#[cfg(unix)]
fn get_time(id: libc::clockid_t) -> Duration {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Duration::ZERO;
    }

    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[cfg(windows)]
fn get_time(query: unsafe extern "system" fn(*mut u64)) -> Duration {
    const UNITS_PER_SECOND: u64 = 10_000_000;

    let mut ret = 0u64;
    unsafe { query(&mut ret) };

    Duration::new(
        ret / UNITS_PER_SECOND,
        (ret % UNITS_PER_SECOND) as u32 * 100,
    )
}

#[cfg(windows)]
pub struct TimerResolution {
    is_set: bool,
}

#[cfg(windows)]
impl TimerResolution {
    const PERIOD_MS: u32 = 1;

    pub fn new() -> TimerResolution {
        TimerResolution {
            is_set: unsafe { timeBeginPeriod(TimerResolution::PERIOD_MS) } == TIMERR_NOERROR,
        }
    }
}

#[cfg(windows)]
impl Drop for TimerResolution {
    fn drop(&mut self) {
        if self.is_set {
            unsafe { timeEndPeriod(TimerResolution::PERIOD_MS) };
        }
    }
}

// SuspendDetector measures for how long the device has been suspended.
pub struct SuspendDetector {
    total: Duration,
    awake: Duration,
}

impl SuspendDetector {
    pub fn new() -> SuspendDetector {
        SuspendDetector {
            total: now(),
            awake: get_awake_time(),
        }
    }

    // check returns the time during which the device has been suspended since
    // the last check.
    pub fn check(&mut self) -> Duration {
        self.check_at(now(), get_awake_time())
    }

    fn check_at(&mut self, total: Duration, awake: Duration) -> Duration {
        let ret = total
            .saturating_sub(self.total)
            .saturating_sub(awake.saturating_sub(self.awake));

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

        let a = get_awake_time();
        std::thread::sleep(Duration::from_millis(5));
        let b = get_awake_time();
        assert!(b - a >= Duration::from_millis(5));
        assert!(b <= now());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn test_timer_resolution() {
        let resolution = TimerResolution::new();
        assert!(resolution.is_set);

        let start = std::time::Instant::now();
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn test_suspend_detector() {
        let mut d = SuspendDetector::new();
        std::thread::sleep(Duration::from_millis(20));
        assert!(d.check() < Duration::from_millis(10));

        let total = d.total + Duration::from_secs(80);
        let awake = d.awake + Duration::from_secs(20);
        assert_eq!(d.check_at(total, awake), Duration::from_secs(60));
        assert_eq!(d.check_at(total, awake), Duration::ZERO);
    }
}
