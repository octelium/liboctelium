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

use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use tokio::sync::watch;

use crate::config::{Config, TunnelMode};
use crate::errors::{Error, Result};
use crate::host::Host;
use crate::network::NetworkState;
#[cfg(target_os = "linux")]
use crate::platform::KernelHandle;
use crate::profile::Profile;
use crate::quicv0::QuicEngine;
use crate::tun::Tun;
use crate::wg::WgEngine;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportStatus {
    // Revision is that of the config that the status belongs to.
    pub revision: u64,
    pub gateways: u32,
    pub connected_gateways: u32,
    // IsConnected is false whenever no Gateway is currently reachable or
    // whenever the transport has not reported its status yet.
    pub is_connected: bool,
    pub err: Option<Error>,
}

// TransportCtx is what the transports need from the tunnel. The transports
// observe the underlying network by themselves.
#[derive(Clone)]
pub struct TransportCtx {
    pub host: Arc<Host>,
    pub profile: Profile,
    pub tls: Arc<QuicClientConfig>,
    pub network_rx: watch::Receiver<NetworkState>,
    pub status_tx: watch::Sender<TransportStatus>,
}

#[derive(Clone)]
pub enum Device {
    Tun(Tun),
    #[cfg(target_os = "linux")]
    Kernel(KernelHandle),
}

impl Device {
    pub async fn wait_failed(&self) {
        match self {
            Device::Tun(tun) => tun.wait_failed().await,
            #[cfg(target_os = "linux")]
            Device::Kernel(handle) => handle.wait_removed().await,
        }
    }

    pub fn close(&self) {
        match self {
            Device::Tun(tun) => tun.close(),
            #[cfg(target_os = "linux")]
            Device::Kernel(_) => {}
        }
    }
}

pub enum Transport {
    WireGuard(WgEngine),
    QUICV0(QuicEngine),
}

impl Transport {
    pub fn new(ctx: TransportCtx, dev: Device, cfg: &Config) -> Result<Transport> {
        match (cfg.tunnel_mode, dev) {
            (TunnelMode::WireGuard, Device::Tun(tun)) => {
                Ok(Transport::WireGuard(WgEngine::new(ctx, tun, cfg)?))
            }
            (TunnelMode::QUICV0, Device::Tun(tun)) => {
                Ok(Transport::QUICV0(QuicEngine::new(ctx, tun, cfg)?))
            }
            #[cfg(target_os = "linux")]
            (TunnelMode::WireGuard, Device::Kernel(handle)) => Ok(Transport::WireGuard(
                WgEngine::new_kernel(ctx, handle, cfg)?,
            )),
            #[cfg(target_os = "linux")]
            (TunnelMode::QUICV0, Device::Kernel(_)) => {
                Err(Error::internal("QUICv0 requires a TUN device"))
            }
        }
    }

    pub fn get_mode(&self) -> TunnelMode {
        match self {
            Transport::WireGuard(_) => TunnelMode::WireGuard,
            Transport::QUICV0(_) => TunnelMode::QUICV0,
        }
    }

    pub fn update(&mut self, cfg: &Config) -> Result<()> {
        match self {
            Transport::WireGuard(e) => e.update(cfg),
            Transport::QUICV0(e) => {
                e.update(cfg);
                Ok(())
            }
        }
    }

    // wait_closed waits until the transport unexpectedly exits.
    pub async fn wait_closed(&mut self) {
        match self {
            Transport::WireGuard(e) => e.wait_closed().await,
            Transport::QUICV0(e) => e.wait_closed().await,
        }
    }

    pub async fn stop(self) {
        match self {
            Transport::WireGuard(e) => e.stop().await,
            Transport::QUICV0(e) => e.stop().await,
        }
    }
}

pub fn get_no_gateway_err() -> Error {
    Error::transport("The Cluster has no usable Gateway")
}
