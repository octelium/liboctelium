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

use tokio::sync::watch;

use crate::config::{Config, TunnelMode};
use crate::errors::{Error, Result};
use crate::host::Host;
use crate::network::NetworkState;
use crate::profile::Profile;
use crate::quicv0::QuicEngine;
use crate::tun::Tun;
use crate::wg::{self, WgDevice, WgEngine};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportStatus {
    pub gateways: u32,
    pub connected_gateways: u32,
    pub err: Option<Error>,
}

pub enum Transport {
    WireGuard(WgEngine),
    QUICV0(QuicEngine),
}

#[derive(Clone)]
pub enum StatsSource {
    None,
    WireGuard(Arc<WgDevice>),
}

impl StatsSource {
    pub async fn get_connected_gateways(&self) -> Option<u32> {
        match self {
            StatsSource::None => None,
            StatsSource::WireGuard(device) => Some(wg::get_connected_gateways(device).await),
        }
    }
}

impl Transport {
    pub async fn new(
        host: Arc<Host>,
        tun: Tun,
        cfg: &Config,
        profile: &Profile,
        network: &NetworkState,
        status_tx: watch::Sender<TransportStatus>,
    ) -> Result<Transport> {
        match cfg.tunnel_mode {
            TunnelMode::WireGuard => Ok(Transport::WireGuard(
                WgEngine::new(host, tun, cfg, profile, network, status_tx).await?,
            )),
            TunnelMode::QUICV0 => Ok(Transport::QUICV0(QuicEngine::new(
                host, tun, cfg, profile, network, status_tx,
            )?)),
        }
    }

    pub fn get_mode(&self) -> TunnelMode {
        match self {
            Transport::WireGuard(_) => TunnelMode::WireGuard,
            Transport::QUICV0(_) => TunnelMode::QUICV0,
        }
    }

    pub fn get_stats_source(&self) -> StatsSource {
        match self {
            Transport::WireGuard(e) => StatsSource::WireGuard(e.device()),
            Transport::QUICV0(_) => StatsSource::None,
        }
    }

    pub async fn update(&mut self, cfg: &Config) -> Result<()> {
        match self {
            Transport::WireGuard(e) => e.update(cfg).await,
            Transport::QUICV0(e) => {
                e.update(cfg);
                Ok(())
            }
        }
    }

    pub async fn set_network(&mut self, network: &NetworkState) -> Result<()> {
        match self {
            Transport::WireGuard(e) => e.set_network(network).await,
            Transport::QUICV0(e) => {
                e.set_network(network);
                Ok(())
            }
        }
    }

    pub async fn stop(self) {
        match self {
            Transport::WireGuard(e) => e.stop().await,
            Transport::QUICV0(e) => e.stop().await,
        }
    }
}
