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
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::errors::{Error, Result};

const POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_OUTPUT_LEN: u64 = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

// run_command returns the trimmed output of the command. The command is killed
// once it is cancelled.
pub fn run_command(
    cmd: &mut Command,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Output> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let cancelled_err = || Error::platform(format!("{name} is cancelled"));

    if cancel.is_cancelled() {
        return Err(cancelled_err());
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::platform(format!("Could not run {name}: {e}")))?;

    let stdout = child.stdout.take().map(spawn_read);
    let stderr = child.stderr.take().map(spawn_read);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline && !cancel.is_cancelled() => {
                std::thread::sleep(POLL_INTERVAL)
            }
            res => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match res {
                    Err(e) => Error::platform(format!("Could not wait for {name}: {e}")),
                    _ if cancel.is_cancelled() => cancelled_err(),
                    _ => Error::platform(format!("Timed out waiting for {name}")),
                });
            }
        }
    };

    let get_output = |itm: Option<JoinHandle<String>>| {
        itm.and_then(|itm| itm.join().ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let ret = Output {
        stdout: get_output(stdout),
        stderr: get_output(stderr),
    };

    if !status.success() {
        return Err(Error::platform(format!("{name} failed: {}", ret.stderr)));
    }

    Ok(ret)
}

fn spawn_read(mut arg: impl Read + Send + 'static) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut ret = Vec::new();
        let _ = arg.by_ref().take(MAX_OUTPUT_LEN).read_to_end(&mut ret);
        let _ = io::copy(&mut arg, &mut io::sink());

        String::from_utf8_lossy(&ret).into_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn run(cmd: &str, timeout: Duration) -> Result<Output> {
        run_command(
            Command::new("sh").args(["-c", cmd]),
            timeout,
            &CancellationToken::new(),
        )
    }

    #[test]
    fn test_run_command() {
        let ret = run("echo output; echo warning >&2", TIMEOUT).unwrap();
        assert_eq!(ret.stdout, "output");
        assert_eq!(ret.stderr, "warning");

        let err = run("echo invalid >&2; exit 1", TIMEOUT).unwrap_err();
        assert!(err.message().contains("invalid"), "{err}");

        let ret = run("head -c 200000 /dev/zero | tr '\\0' a >&2", TIMEOUT).unwrap();
        assert_eq!(ret.stderr.len() as u64, MAX_OUTPUT_LEN);

        let start = Instant::now();
        let err = run("exec sleep 30", Duration::from_millis(50)).unwrap_err();
        assert!(err.message().contains("Timed out"));
        assert!(start.elapsed() < TIMEOUT);

        let ret = run_command(
            &mut Command::new("octelium-invalid"),
            TIMEOUT,
            &CancellationToken::new(),
        );
        assert!(ret.is_err());
    }

    #[test]
    fn test_run_command_cancel() {
        let cancel = CancellationToken::new();
        let start = Instant::now();

        std::thread::scope(|s| {
            let handle =
                s.spawn(|| run_command(Command::new("sleep").arg("30"), TIMEOUT * 6, &cancel));
            std::thread::sleep(Duration::from_millis(50));
            cancel.cancel();

            let err = handle.join().unwrap().unwrap_err();
            assert!(err.message().contains("cancelled"), "{err}");
        });
        assert!(start.elapsed() < TIMEOUT);

        assert!(run_command(&mut Command::new("true"), TIMEOUT, &cancel).is_err());
    }
}
