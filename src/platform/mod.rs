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

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod command;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native;
#[cfg(target_os = "linux")]
mod netlink;

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::NetworkConfig;
use crate::errors::{Error, Result};
use crate::host::{Host, Request, Response};

const PLATFORM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(not(target_os = "macos"))]
pub const DEFAULT_DEVICE_NAME: &str = "octelium";
#[cfg(target_os = "macos")]
pub const DEFAULT_DEVICE_NAME: &str = "utun";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformMode {
    Host,
    Native,
}

// NetworkInfo is the state of the OS network interface that is created by the
// native platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkInfo {
    pub device_name: String,
    pub mtu: u32,
    pub is_dns_configured: bool,
}

// Platform configures the OS network interface of the tunnel. apply returns
// a new TUN file descriptor whenever the interface has been (re)created.
pub enum Platform {
    Host(HostPlatform),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Native(native::NativePlatform),
}

impl Platform {
    pub fn new(
        mode: PlatformMode,
        host: Arc<Host>,
        device_name: &str,
        cancel: CancellationToken,
    ) -> Result<Platform> {
        match mode {
            PlatformMode::Host => {
                let _ = (device_name, cancel);
                Ok(Platform::Host(HostPlatform {
                    host,
                    generation: 0,
                }))
            }
            PlatformMode::Native => {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    let _ = host;
                    Ok(Platform::Native(native::NativePlatform::new(
                        device_name,
                        cancel,
                    )?))
                }

                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let _ = (host, device_name, cancel);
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
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Platform::Native(p) => tokio::task::block_in_place(|| p.apply(cfg)),
        }
    }

    pub fn is_applied(&self, cfg: &NetworkConfig) -> bool {
        match self {
            Platform::Host(_) => {
                let _ = cfg;
                true
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Platform::Native(p) => p.is_applied(cfg),
        }
    }

    pub fn get_network_info(&self) -> Option<NetworkInfo> {
        match self {
            Platform::Host(_) => None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Platform::Native(p) => p.get_network_info(),
        }
    }

    // reset is called once the interface no longer exists.
    pub fn reset(&mut self) {
        match self {
            Platform::Host(_) => {}
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Platform::Native(p) => tokio::task::block_in_place(|| p.reset()),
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
            Response::ApplyNetworkConfig { tun_fd } => Ok(tun_fd),
            _ => Err(Error::internal("Invalid response type")),
        }
    }
}
