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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::{Config, NetworkConfig, TunnelMode};
use crate::errors::{Error, Result};
use crate::host::{Callbacks, Host, LogLevel, State, lock};
use crate::log;
use crate::network::NetworkState;
use crate::platform::{Platform, PlatformMode};
use crate::profile::Profile;
use crate::stats::{Snapshot, Stats};
use crate::transport::{StatsSource, Transport, TransportStatus};
use crate::tun::Tun;

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const STATS_TIMEOUT: Duration = Duration::from_secs(1);

const MAX_BLOCKING_THREADS: usize = 4;

pub struct Opts {
    pub platform: PlatformMode,
    pub device_name: String,
    pub log_level: LogLevel,
}

pub struct Tunnel {
    host: Arc<Host>,
    runtime: Mutex<Option<Runtime>>,
    config_tx: watch::Sender<Option<Arc<Config>>>,
    network_tx: watch::Sender<NetworkState>,
    stats: Arc<Stats>,
    stats_source: Arc<Mutex<StatsSource>>,
    cancel: CancellationToken,
    controller: Mutex<Option<JoinHandle<()>>>,
    is_closed: AtomicBool,
    _log: log::Registration,
}

impl Tunnel {
    pub fn new(cb: Callbacks, opts: Opts) -> Result<Arc<Tunnel>> {
        let host = Host::new(cb, opts.log_level)?;
        let log = log::register(&host);

        let profile = Profile::get();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(profile.worker_threads)
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .thread_name("octelium")
            .enable_all()
            .build()
            .map_err(|e| Error::internal(format!("Could not create the async runtime: {e}")))?;

        let platform = Platform::new(opts.platform, host.clone(), &opts.device_name)?;

        let (config_tx, config_rx) = watch::channel(None);
        let (network_tx, network_rx) = watch::channel(NetworkState::default());
        let (status_tx, status_rx) = watch::channel(TransportStatus::default());

        let stats = Arc::new(Stats::default());
        let stats_source = Arc::new(Mutex::new(StatsSource::None));
        let cancel = CancellationToken::new();

        let controller = Controller {
            host: host.clone(),
            platform,
            profile,
            stats: stats.clone(),
            stats_source: stats_source.clone(),
            config_rx,
            network_rx,
            status_tx,
            status_rx,
            tun: None,
            transport: None,
            net_cfg: None,
            network: NetworkState::default(),
            state: State::Idle,
            err: None,
            sent: None,
        };

        let handle = runtime.spawn(controller.run(cancel.clone()));

        Ok(Arc::new(Tunnel {
            host,
            runtime: Mutex::new(Some(runtime)),
            config_tx,
            network_tx,
            stats,
            stats_source,
            cancel,
            controller: Mutex::new(Some(handle)),
            is_closed: AtomicBool::new(false),
            _log: log,
        }))
    }

    fn check_closed(&self) -> Result<()> {
        if self.is_closed.load(Ordering::Acquire) {
            return Err(Error::invalid_state("The tunnel is closed"));
        }

        Ok(())
    }

    pub fn host(&self) -> &Arc<Host> {
        &self.host
    }

    pub fn set_config(&self, cfg: Config) -> Result<()> {
        self.check_closed()?;

        self.config_tx.send_replace(Some(Arc::new(cfg)));

        Ok(())
    }

    pub fn set_network_state(&self, is_available: bool, id: String) -> Result<()> {
        self.check_closed()?;

        self.network_tx.send_if_modified(|cur| {
            if cur.is_available == is_available && cur.id == id {
                return false;
            }

            cur.is_available = is_available;
            cur.id = id;
            cur.generation += 1;
            true
        });

        Ok(())
    }

    pub fn get_stats(&self) -> Result<Snapshot> {
        self.check_closed()?;

        let mut ret = self.stats.get();

        let source = lock(&self.stats_source).clone();
        let handle = lock(&self.runtime).as_ref().map(|rt| rt.handle().clone());

        if let Some(handle) = handle
            && tokio::runtime::Handle::try_current().is_err()
            && let Ok(Some(n)) = handle.block_on(async {
                tokio::time::timeout(STATS_TIMEOUT, source.get_connected_gateways()).await
            })
        {
            ret.connected_gateways = n;
        }

        Ok(ret)
    }

    pub fn close(&self) {
        if self.is_closed.swap(true, Ordering::AcqRel) {
            return;
        }

        debug!("Closing the tunnel");

        self.cancel.cancel();

        let controller = lock(&self.controller).take();
        let runtime = lock(&self.runtime).take();
        *lock(&self.stats_source) = StatsSource::None;

        if let Some(runtime) = runtime {
            if tokio::runtime::Handle::try_current().is_ok() {
                warn!(
                    "The tunnel is closed from within the async runtime. Closing it asynchronously"
                );
                std::thread::spawn(move || runtime.shutdown_timeout(CLOSE_TIMEOUT));
            } else {
                if let Some(controller) = controller {
                    let _ = runtime
                        .block_on(async { tokio::time::timeout(CLOSE_TIMEOUT, controller).await });
                }
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
            }
        }

        self.host.close();

        self.config_tx.send_replace(None);
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.close();
    }
}

struct Controller {
    host: Arc<Host>,
    platform: Platform,
    profile: Profile,
    stats: Arc<Stats>,
    stats_source: Arc<Mutex<StatsSource>>,
    config_rx: watch::Receiver<Option<Arc<Config>>>,
    network_rx: watch::Receiver<NetworkState>,
    status_tx: watch::Sender<TransportStatus>,
    status_rx: watch::Receiver<TransportStatus>,
    tun: Option<Tun>,
    transport: Option<Transport>,
    net_cfg: Option<NetworkConfig>,
    network: NetworkState,
    state: State,
    err: Option<Error>,
    sent: Option<(State, Option<Error>)>,
}

impl Controller {
    async fn run(mut self, cancel: CancellationToken) {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = self.config_rx.changed() => {
                    if res.is_err() {
                        break;
                    }

                    let Some(cfg) = self.config_rx.borrow_and_update().clone() else {
                        continue;
                    };

                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = self.reconcile(&cfg) => {}
                    }
                }
                res = self.network_rx.changed() => {
                    if res.is_err() {
                        break;
                    }

                    let network = self.network_rx.borrow_and_update().clone();

                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = self.set_network(network) => {}
                    }
                }
                _ = self.status_rx.changed() => {
                    self.status_rx.borrow_and_update();
                    self.update_state();
                }
            }
        }

        self.close().await;
    }

    async fn reconcile(&mut self, cfg: &Config) {
        match self.do_reconcile(cfg).await {
            Ok(()) => {
                self.err = None;
                self.update_state();
            }
            Err(err) => {
                warn!("Could not apply the tunnel config: {err}");

                if self.transport.is_none() {
                    self.state = State::Failed;
                }

                self.err = Some(err);
                self.update_state();
            }
        }
    }

    async fn do_reconcile(&mut self, cfg: &Config) -> Result<()> {
        let net_cfg = cfg.get_network_config()?;

        if matches!(self.state, State::Idle | State::Failed) {
            self.state = State::Connecting;
            self.err = None;
            self.update_state();
        }

        if self.tun.is_none() || self.net_cfg.as_ref() != Some(&net_cfg) {
            let fd = self.platform.apply(&net_cfg).await?;

            match (fd, &self.tun) {
                (Some(fd), None) => {
                    self.tun = Some(Tun::new(fd, net_cfg.mtu, self.stats.clone())?);
                }
                (Some(fd), Some(tun)) => {
                    debug!("Swapping the TUN device");
                    tun.swap(fd)?;
                }
                (None, None) => {
                    return Err(Error::platform("The TUN device is not available"));
                }
                (None, Some(_)) => {}
            }

            if let Some(tun) = &self.tun {
                tun.set_mtu(net_cfg.mtu);
            }

            self.net_cfg = Some(net_cfg);
        }

        let Some(tun) = self.tun.clone() else {
            return Err(Error::internal("The TUN device is not initialized"));
        };

        if let Some(transport) = &self.transport
            && transport.get_mode() != cfg.tunnel_mode
        {
            debug!("The tunnel mode has changed. Replacing the transport");
            self.stop_transport().await;
        }

        match &mut self.transport {
            Some(transport) => transport.update(cfg).await?,
            None => {
                let transport = Transport::new(
                    self.host.clone(),
                    tun,
                    cfg,
                    &self.profile,
                    &self.network,
                    self.status_tx.clone(),
                )
                .await?;

                *lock(&self.stats_source) = transport.get_stats_source();
                self.transport = Some(transport);
            }
        }

        Ok(())
    }

    async fn set_network(&mut self, network: NetworkState) {
        debug!(
            "Setting the network state: available: {} id: {}",
            network.is_available, network.id
        );

        self.network = network;

        if let Some(transport) = &mut self.transport
            && let Err(err) = transport.set_network(&self.network).await
        {
            warn!("Could not apply the network state: {err}");
        }

        self.update_state();
    }

    fn get_state(&self) -> State {
        let Some(transport) = &self.transport else {
            return self.state;
        };

        if !self.network.is_available {
            return State::Reconnecting;
        }

        match transport.get_mode() {
            TunnelMode::WireGuard => State::Connected,
            TunnelMode::QUICV0 => {
                let st = self.status_rx.borrow();
                if st.gateways == 0 || st.connected_gateways > 0 {
                    State::Connected
                } else if self.state == State::Connecting {
                    State::Connecting
                } else {
                    State::Reconnecting
                }
            }
        }
    }

    fn update_state(&mut self) {
        self.state = self.get_state();

        let status = self.status_rx.borrow().clone();
        self.stats.set_state(self.state as u32);
        self.stats
            .set_gateways(status.gateways, status.connected_gateways);

        let err = self.err.clone().or(status.err);

        let cur = Some((self.state, err.clone()));
        if self.sent == cur {
            return;
        }

        debug!("Tunnel state: {:?} err: {:?}", self.state, err);

        self.sent = cur;
        self.host.send_state(self.state, err);
    }

    async fn stop_transport(&mut self) {
        *lock(&self.stats_source) = StatsSource::None;

        if let Some(transport) = self.transport.take() {
            transport.stop().await;
        }

        self.status_tx.send_replace(TransportStatus::default());
    }

    async fn close(mut self) {
        debug!("Closing dev controller");

        self.stop_transport().await;
        self.platform.close().await;

        if let Some(tun) = self.tun.take() {
            tun.close();
        }

        debug!("Closed dev controller");
    }
}
