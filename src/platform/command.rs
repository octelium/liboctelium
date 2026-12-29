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

use std::io::{self, Read};
use std::process::{ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

use crate::errors::{Error, Result};

const POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_STDERR_LEN: u64 = 4096;

// run_command returns the trimmed standard error of the command.
pub fn run_command(cmd: &mut Command, timeout: Duration) -> Result<String> {
    let name = cmd.get_program().to_string_lossy().into_owned();

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::platform(format!("Could not run {name}: {e}")))?;

    let stderr = child
        .stderr
        .take()
        .map(|itm| std::thread::spawn(move || read_stderr(itm)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            res => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::platform(match res {
                    Err(e) => format!("Could not wait for {name}: {e}"),
                    _ => format!("Timed out waiting for {name}"),
                }));
            }
        }
    };

    let stderr = stderr.and_then(|itm| itm.join().ok()).unwrap_or_default();
    let stderr = stderr.trim();

    if !status.success() {
        return Err(Error::platform(format!("{name} failed: {stderr}")));
    }

    Ok(stderr.to_string())
}

fn read_stderr(mut arg: ChildStderr) -> String {
    let mut ret = Vec::new();
    let _ = arg.by_ref().take(MAX_STDERR_LEN).read_to_end(&mut ret);
    let _ = io::copy(&mut arg, &mut io::sink());

    String::from_utf8_lossy(&ret).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_command() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        assert_eq!(run_command(&mut Command::new("true"), TIMEOUT).unwrap(), "");
        assert!(run_command(&mut Command::new("octelium-invalid"), TIMEOUT).is_err());

        let ret = run_command(Command::new("sh").args(["-c", "echo warning >&2"]), TIMEOUT);
        assert_eq!(ret.unwrap(), "warning");

        let err = run_command(
            Command::new("sh").args(["-c", "echo invalid >&2; exit 1"]),
            TIMEOUT,
        )
        .unwrap_err();
        assert!(err.message().contains("invalid"), "{err}");

        let ret = run_command(
            Command::new("sh").args(["-c", "head -c 200000 /dev/zero | tr '\\0' a >&2"]),
            TIMEOUT,
        );
        assert_eq!(ret.unwrap().len() as u64, MAX_STDERR_LEN);

        let start = Instant::now();
        let err = run_command(Command::new("sleep").arg("30"), Duration::from_millis(50));
        assert!(err.unwrap_err().message().contains("Timed out"));
        assert!(start.elapsed() < TIMEOUT);
    }
}
