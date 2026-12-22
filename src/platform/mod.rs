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

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod netlink;

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use tracing::debug;

use crate::config::NetworkConfig;
use crate::errors::{Error, Result};
use crate::host::{Host, Request, Response};

const PLATFORM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub const DEFAULT_DEVICE_NAME: &str = "octelium";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformMode {
    Host,
    Native,
}

// Platform configures the OS network interface of the tunnel. apply returns
// a new TUN file descriptor whenever the interface has been (re)created.
pub enum Platform {
    Host(HostPlatform),
    #[cfg(target_os = "linux")]
    Linux(linux::LinuxPlatform),
}

impl Platform {
    pub fn new(mode: PlatformMode, host: Arc<Host>, device_name: &str) -> Result<Platform> {
        match mode {
            PlatformMode::Host => Ok(Platform::Host(HostPlatform {
                host,
                generation: 0,
            })),
            PlatformMode::Native => {
                #[cfg(target_os = "linux")]
                {
                    let _ = host;
                    Ok(Platform::Linux(linux::LinuxPlatform::new(device_name)))
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (host, device_name);
                    Err(Error::unsupported(
                        "The native platform mode is not supported on this OS",
                    ))
                }
            }
        }
    }

    pub async fn apply(&mut self, cfg: &NetworkConfig) -> Result<Option<OwnedFd>> {
        match self {
            Platform::Host(p) => p.apply(cfg).await,
            #[cfg(target_os = "linux")]
            Platform::Linux(p) => tokio::task::block_in_place(|| p.apply(cfg)),
        }
    }

    // reset is called once the interface no longer exists.
    pub fn reset(&mut self) {
        match self {
            Platform::Host(_) => {}
            #[cfg(target_os = "linux")]
            Platform::Linux(p) => tokio::task::block_in_place(|| p.reset()),
        }
    }
}

pub struct HostPlatform {
    host: Arc<Host>,
    generation: u64,
}

impl HostPlatform {
    async fn apply(&mut self, cfg: &NetworkConfig) -> Result<Option<OwnedFd>> {
        self.generation += 1;

        debug!(
            "Applying the tunnel configuration: generation: {} cfg: {cfg:?}",
            self.generation
        );

        let resp = self
            .host
            .do_request(
                Request::ApplyNetworkConfig {
                    generation: self.generation,
                    config: cfg.clone(),
                },
                PLATFORM_REQUEST_TIMEOUT,
            )
            .await
            .map_err(|e| {
                Error::new(
                    e.code(),
                    format!(
                        "The platform could not apply the tunnel configuration: {}",
                        e.message()
                    ),
                )
            })?;

        match resp {
            Response::ApplyNetworkConfig { tun_fd: Some(fd) } => Ok(Some(fd)),
            _ => Err(Error::platform(
                "The platform did not provide the TUN file descriptor",
            )),
        }
    }
}
