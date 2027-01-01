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

use std::io;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    boot_id: String,
    pid_namespace: String,
    pid: u32,
    started_at: u64,
}

const MARKER_PREFIX: &str = "liboctelium";

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const PID_NAMESPACE_PATH: &str = "/proc/self/ns/pid";

impl Owner {
    pub fn current() -> io::Result<Owner> {
        let pid = std::process::id();

        Ok(Owner {
            boot_id: std::fs::read_to_string(BOOT_ID_PATH)?.trim().to_string(),
            pid_namespace: std::fs::read_link(PID_NAMESPACE_PATH)?
                .to_string_lossy()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect(),
            pid,
            started_at: get_start_time(pid)?,
        })
    }

    pub fn get_marker(&self, id: u64) -> String {
        format!(
            "{MARKER_PREFIX}:{}:{}:{}:{}:{id}",
            self.boot_id, self.pid_namespace, self.pid, self.started_at
        )
    }

    pub fn parse(arg: &str) -> Option<(Owner, u64)> {
        let fields: Vec<&str> = arg.split(':').collect();
        let [MARKER_PREFIX, boot_id, pid_namespace, pid, started_at, id] = fields[..] else {
            return None;
        };

        let owner = Owner {
            boot_id: boot_id.to_string(),
            pid_namespace: pid_namespace.to_string(),
            pid: pid.parse().ok().filter(|pid| *pid != 0)?,
            started_at: started_at.parse().ok()?,
        };

        Some((owner, id.parse().ok()?))
    }

    pub fn is_running(&self) -> bool {
        let Ok(cur) = Owner::current() else {
            return true;
        };

        if *self == cur {
            return true;
        }

        if self.boot_id != cur.boot_id {
            return false;
        }

        if self.pid_namespace != cur.pid_namespace {
            return true;
        }

        let is_dead = unsafe { libc::kill(self.pid as libc::pid_t, 0) } != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);

        !is_dead && get_start_time(self.pid).map_or(true, |t| t == self.started_at)
    }
}

fn get_start_time(pid: u32) -> io::Result<u64> {
    parse_start_time(&std::fs::read_to_string(format!("/proc/{pid}/stat"))?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid process stat"))
}

fn parse_start_time(arg: &str) -> Option<u64> {
    const IDX: usize = 19;

    let (_, fields) = arg.rsplit_once(')')?;
    fields.split_whitespace().nth(IDX)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_owner() {
        let cur = Owner::current().unwrap();
        assert!(cur.is_running());
        assert_eq!(Owner::parse(&cur.get_marker(7)), Some((cur.clone(), 7)));
        assert!(cur.get_marker(u64::MAX).len() < libc::IFNAMSIZ * 16);

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let owner = Owner {
            pid: child.id(),
            started_at: get_start_time(child.id()).unwrap(),
            ..cur.clone()
        };
        assert!(owner.is_running());
        assert!(
            !Owner {
                started_at: owner.started_at + 1,
                ..owner.clone()
            }
            .is_running()
        );

        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!owner.is_running());
        assert!(
            Owner {
                pid_namespace: "1".to_string(),
                ..owner.clone()
            }
            .is_running()
        );
        assert!(
            !Owner {
                boot_id: "1".to_string(),
                ..cur
            }
            .is_running()
        );
    }

    #[test]
    fn test_parse() {
        for arg in [
            "",
            "liboctelium",
            "liboctelium:a:1:2:3",
            "liboctelium:a:1:x:3:4",
            "liboctelium:a:1:0:3:4",
            "liboctelium:a:1:2:3:x",
            "liboctelium:a:1:2:3:4:5",
            "other:a:1:2:3:4",
        ] {
            assert!(Owner::parse(arg).is_none(), "{arg}");
        }
        assert!(Owner::parse("liboctelium:a:1:2:3:4").is_some());
    }

    #[test]
    fn test_parse_start_time() {
        let fields: Vec<String> = (3..=52).map(|i| i.to_string()).collect();
        let stat = format!("1 (a) b) (c) {}", fields.join(" "));
        assert_eq!(parse_start_time(&stat), Some(22));
        assert!(parse_start_time("1 (a) S 1").is_none());
        assert!(parse_start_time("").is_none());
    }
}
