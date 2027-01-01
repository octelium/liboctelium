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
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::{Config, ImplementationMode, NetworkConfig};
use crate::errors::{Error, Result};
use crate::host::{Callbacks, Host, LogLevel, State, lock};
use crate::log::Logger;
use crate::network::{NetworkState, get_backoff};
use crate::platform::{Handle, NetworkInfo, Platform, PlatformMode};
use crate::profile::Profile;
use crate::quicv0::{self, TLSOpts};
use crate::stats::{Snapshot, Stats};
use crate::transport::{Device, Transport, TransportCtx, TransportStatus};
use crate::tun::{Flow, Tun};

// CLOSE_TIMEOUT is enough for the transport and the interface to be cleaned up.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const TRANSPORT_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

const MAX_BLOCKING_THREADS: usize = 4;
const BLOCKING_THREAD_KEEPALIVE: Duration = Duration::from_secs(2);

const RETRY_BACKOFF_MIN: Duration = Duration::from_secs(2);
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(120);

const SYNC_DELAY: Duration = Duration::from_secs(1);
const SYNC_DELAY_MAX: Duration = Duration::from_secs(60);
const SYNC_RETRY_DELAY: Duration = Duration::from_secs(5);
const SYNC_RESET_TIMEOUT: Duration = Duration::from_secs(300);

const MAX_FAST_REPAIRS: u32 = 5;

pub struct Opts {
    pub platform: PlatformMode,
    pub device_name: String,
    pub log_level: LogLevel,
    pub tls: TLSOpts,
}

pub struct Tunnel {
    host: Arc<Host>,
    is_kernel_supported: bool,
    logger: Logger,
    runtime: Mutex<Option<Runtime>>,
    config_tx: watch::Sender<Option<Arc<Config>>>,
    network_tx: watch::Sender<NetworkState>,
    stats: Arc<Stats>,
    flow: Option<Arc<Flow>>,
    cancel: CancellationToken,
    controller: Mutex<Option<JoinHandle<()>>>,
    is_closed: AtomicBool,
    closing: Mutex<()>,
}

impl Tunnel {
    pub fn new(cb: Callbacks, opts: Opts) -> Result<Arc<Tunnel>> {
        let host = Host::new(cb, opts.log_level)?;
        let logger = Logger::new(&host);
        let tls = logger.run(|| quicv0::get_client_config(&opts.tls))?;

        let profile = Profile::get();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(profile.worker_threads)
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .thread_keep_alive(BLOCKING_THREAD_KEEPALIVE)
            .thread_name("octelium")
            .on_thread_start({
                let logger = logger.clone();
                move || logger.install()
            })
            .enable_all()
            .build()
            .map_err(|e| Error::internal(format!("Could not create the async runtime: {e}")))?;

        let cancel = CancellationToken::new();
        let platform = Platform::new(
            opts.platform,
            host.clone(),
            &opts.device_name,
            cancel.clone(),
        )?;

        let (config_tx, config_rx) = watch::channel(None);
        let (network_tx, network_rx) = watch::channel(NetworkState::default());
        let (status_tx, status_rx) = watch::channel(TransportStatus::default());

        let stats = Arc::new(Stats::default());
        let flow = host
            .has_flow()
            .then(|| Flow::new(host.clone(), stats.clone()));

        let controller = Controller {
            host: host.clone(),
            platform,
            stats: stats.clone(),
            flow: flow.clone(),
            config_rx,
            network_rx: network_rx.clone(),
            status_rx,
            ctx: TransportCtx {
                host: host.clone(),
                profile,
                tls,
                network_rx,
                status_tx,
            },
            cfg: None,
            dev: None,
            is_established: false,
            transport: None,
            domain: String::new(),
            net_cfg: None,
            is_stale: false,
            is_incomplete: false,
            network_info: None,
            state: State::Idle,
            err: None,
            degraded_err: None,
            applied: 0,
            revision: 0,
            sent: None,
            retry_at: None,
            retries: 0,
            sync_at: None,
            repairs: 0,
            repaired_at: None,
        };

        let handle = runtime.spawn(controller.run(cancel.clone()));

        Ok(Arc::new(Tunnel {
            host,
            is_kernel_supported: cfg!(target_os = "linux") && opts.platform == PlatformMode::Native,
            logger,
            runtime: Mutex::new(Some(runtime)),
            config_tx,
            network_tx,
            stats,
            flow,
            cancel,
            controller: Mutex::new(Some(handle)),
            is_closed: AtomicBool::new(false),
            closing: Mutex::new(()),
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

    // set_config returns the revision of the config.
    pub fn set_config(&self, mut cfg: Config) -> Result<u64> {
        self.check_closed()?;
        cfg.get_network_config()?;

        if cfg.get_implementation_mode() == ImplementationMode::Kernel && !self.is_kernel_supported
        {
            return Err(Error::unsupported(
                "The kernel implementation mode is not supported",
            ));
        }

        let mut ret = 0;
        self.config_tx.send_modify(|cur| {
            ret = cur.as_ref().map_or(0, |cur| cur.revision) + 1;
            cfg.revision = ret;
            *cur = Some(Arc::new(cfg));
        });

        Ok(ret)
    }

    pub fn send_packets<'a>(&self, pkts: impl Iterator<Item = &'a [u8]>) -> Result<()> {
        self.check_closed()?;

        let Some(flow) = &self.flow else {
            return Err(Error::unsupported(
                "The packets are not exchanged with the host",
            ));
        };

        flow.push(pkts);

        Ok(())
    }

    // set_network_state sets the state of the underlying network. Setting the
    // same state again verifies that the Gateways are still reachable.
    pub fn set_network_state(&self, is_available: bool, id: String) -> Result<()> {
        self.check_closed()?;

        self.network_tx.send_modify(|cur| {
            if cur.is_available == is_available && cur.id == id {
                cur.checks += 1;
                return;
            }

            cur.is_available = is_available;
            cur.id = id;
            cur.generation += 1;
        });

        Ok(())
    }

    pub fn get_stats(&self) -> Result<Snapshot> {
        self.check_closed()?;

        Ok(self.stats.get())
    }

    pub fn close(&self) {
        if self.is_closed.load(Ordering::Acquire) && self.host.is_callback() {
            return;
        }

        let _guard = lock(&self.closing);

        if self.is_closed.swap(true, Ordering::AcqRel) {
            return;
        }

        self.logger.run(|| debug!("Closing the tunnel"));

        self.cancel.cancel();

        let controller = lock(&self.controller).take();
        let runtime = lock(&self.runtime).take();

        if let Some(runtime) = runtime {
            let logger = self.logger.clone();
            let shutdown = move || {
                if let Some(controller) = controller {
                    let ret = runtime
                        .block_on(async { tokio::time::timeout(CLOSE_TIMEOUT, controller).await });
                    match ret {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            logger.run(|| warn!("The tunnel has unexpectedly exited: {err}"))
                        }
                        Err(_) => logger.run(|| warn!("Timed out closing the tunnel")),
                    }
                }
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
            };

            // A runtime cannot be shut down from within another one.
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = std::thread::spawn(shutdown).join();
            } else {
                shutdown();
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
    stats: Arc<Stats>,
    flow: Option<Arc<Flow>>,
    config_rx: watch::Receiver<Option<Arc<Config>>>,
    network_rx: watch::Receiver<NetworkState>,
    status_rx: watch::Receiver<TransportStatus>,
    ctx: TransportCtx,
    cfg: Option<Arc<Config>>,
    dev: Option<Device>,
    is_established: bool,
    transport: Option<Transport>,
    // The domain of the current transport.
    domain: String,
    // The network config that is currently applied to the interface.
    net_cfg: Option<NetworkConfig>,
    is_stale: bool,
    is_incomplete: bool,
    network_info: Option<NetworkInfo>,
    state: State,
    err: Option<Error>,
    degraded_err: Option<Error>,
    // The revision of the last config that is applied.
    applied: u64,
    // The last applied revision that is also used by the transport.
    revision: u64,
    sent: Option<(State, Option<Error>, u64)>,
    retry_at: Option<Instant>,
    retries: u32,
    sync_at: Option<Instant>,
    repairs: u32,
    repaired_at: Option<Instant>,
}

impl Controller {
    async fn run(mut self, cancel: CancellationToken) {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = self.do_run() => {}
        }

        self.close().await;
    }

    async fn do_run(&mut self) {
        loop {
            let changes = self.platform.get_changes();

            tokio::select! {
                biased;
                res = self.config_rx.changed() => {
                    if res.is_err() {
                        return;
                    }

                    let cfg = self.config_rx.borrow_and_update().clone();
                    if cfg.is_some() {
                        self.cfg = cfg;
                        self.retries = 0;
                        self.reconcile().await;
                    }
                }
                res = self.network_rx.changed() => {
                    if res.is_err() {
                        return;
                    }

                    let network = self.network_rx.borrow_and_update().clone();
                    debug!(
                        "Setting the network state: available: {} id: {}",
                        network.is_available, network.id
                    );
                    self.update_state();
                }
                _ = self.status_rx.changed() => {
                    self.status_rx.borrow_and_update();
                    self.update_state();
                }
                _ = async {
                    match &self.dev {
                        Some(dev) => dev.wait_failed().await,
                        None => std::future::pending().await,
                    }
                }, if self.net_cfg.is_some() => {
                    warn!("The tunnel interface is no longer usable");
                    self.reset_platform();
                    match &self.dev {
                        Some(Device::Tun(tun)) => tun.release(),
                        _ => self.stop_device().await,
                    }
                    self.set_err(Error::platform("The tunnel interface is no longer usable"));
                }
                _ = async {
                    match &mut self.transport {
                        Some(transport) => transport.wait_closed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    warn!("The transport has unexpectedly exited");
                    self.stop_transport().await;
                    self.set_err(Error::internal("The transport has unexpectedly exited"));
                }
                _ = async {
                    match self.retry_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => {
                    debug!("Applying the tunnel config again");
                    self.reconcile().await;
                }
                _ = async {
                    match &changes {
                        Some(changes) => changes.notified().await,
                        None => std::future::pending().await,
                    }
                }, if self.sync_at.is_none() => {
                    self.sync_at = Some(Instant::now() + self.get_sync_delay());
                }
                _ = async {
                    match self.sync_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.sync_at = None;
                    self.sync().await;
                }
            }
        }
    }

    async fn sync(&mut self) {
        if self.net_cfg.is_none() {
            return;
        }

        match self.platform.sync() {
            Ok(true) => {
                warn!("The tunnel interface has been modified. Applying the tunnel config again");
                self.repairs += 1;
                self.repaired_at = Some(Instant::now());
                self.is_stale = true;
                self.reconcile().await;
            }
            Ok(false) => {}
            Err(err) => {
                warn!("Could not check the tunnel interface: {err}");
                self.sync_at = Some(Instant::now() + SYNC_RETRY_DELAY);
            }
        }
    }

    fn get_sync_delay(&mut self) -> Duration {
        if self
            .repaired_at
            .is_some_and(|t| t.elapsed() >= SYNC_RESET_TIMEOUT)
        {
            self.repairs = 0;
        }

        get_sync_delay(self.repairs)
    }

    async fn reconcile(&mut self) {
        let Some(cfg) = self.cfg.clone() else {
            return;
        };

        self.retry_at = None;

        match self.do_reconcile(&cfg).await {
            Ok(()) => {
                self.applied = cfg.revision;
                self.err = None;
                self.degraded_err = self.platform.get_err();
                if let Some(err) = &self.degraded_err {
                    warn!("The tunnel config is not completely applied: {err}");
                }

                if self.is_stale {
                    self.schedule_retry();
                } else {
                    self.retries = 0;
                }
                self.update_state();
            }
            Err(err) => {
                warn!("Could not apply the tunnel config: {err}");
                self.set_err(err);
            }
        }
    }

    // set_err schedules a retry unless the tunnel has never been established
    // in which case it is up to the host to retry.
    fn set_err(&mut self, err: Error) {
        if !self.is_established {
            self.state = State::Failed;
        } else {
            self.schedule_retry();
        }

        self.err = Some(err);
        self.update_state();
    }

    fn schedule_retry(&mut self) {
        self.retries += 1;
        self.retry_at =
            Some(Instant::now() + get_backoff(self.retries, RETRY_BACKOFF_MIN, RETRY_BACKOFF_MAX));
    }

    async fn stop_device(&mut self) {
        self.stop_transport().await;
        if let Some(dev) = self.dev.take() {
            dev.close();
        }
    }

    fn reset_platform(&mut self) {
        #[cfg(target_os = "linux")]
        self.stats.set_source(None);
        self.platform.reset();
        self.net_cfg = None;
        self.degraded_err = None;
        self.update_network_info();
    }

    fn update_network_info(&mut self) {
        let info = self.platform.get_network_info();
        if self.network_info != info {
            self.network_info = info.clone();
            self.host.send_network(info);
        }
    }

    async fn do_reconcile(&mut self, cfg: &Config) -> Result<()> {
        let net_cfg = cfg.get_network_config()?;

        if matches!(self.state, State::Idle | State::Failed) {
            self.state = State::Connecting;
            self.err = None;
            self.update_state();
        }

        if self.transport.is_some() && self.domain != cfg.domain {
            debug!("The domain has changed. Closing the transport");
            self.stop_transport().await;
            self.update_state();
        }

        let mode = cfg.get_implementation_mode();
        if !self.platform.is_compatible(mode) {
            debug!("The implementation mode has changed. Replacing the interface");
            self.stop_device().await;
            self.reset_platform();
            self.update_state();
        }

        // The Gateways are updated even if the current interface could not be
        // reconfigured unless they belong to another Cluster.
        let ret = match &self.net_cfg {
            Some(cur) if cur.is_equivalent(&net_cfg) && !self.is_stale => Ok(()),
            _ => self.apply_network_config(net_cfg, mode).await,
        };

        let Some(dev) = self.dev.clone() else {
            return ret.and(Err(Error::platform(
                "The tunnel interface is not available",
            )));
        };

        if ret.is_err() && self.domain != cfg.domain {
            return ret;
        }

        if let Some(transport) = &self.transport
            && transport.get_mode() != cfg.tunnel_mode
        {
            debug!("The tunnel mode has changed. Replacing the transport");
            self.stop_transport().await;
        }

        match &mut self.transport {
            Some(transport) => transport.update(cfg)?,
            None => {
                self.transport = Some(Transport::new(self.ctx.clone(), dev, cfg)?);
                self.domain = cfg.domain.clone();
            }
        }

        ret
    }

    async fn apply_network_config(
        &mut self,
        net_cfg: NetworkConfig,
        mode: ImplementationMode,
    ) -> Result<()> {
        self.is_stale = true;
        let ret = self.platform.apply(&net_cfg, mode).await;
        self.is_incomplete = ret.is_err() && self.platform.is_native();
        if ret.is_err() {
            self.update_network_info();
        }
        let handle = ret?;

        if let Some(handle) = handle {
            if let Err(err) = self.set_handle(handle).await {
                self.reset_platform();
                return Err(err);
            }
        } else if self.dev.is_none()
            && let Some(flow) = &self.flow
        {
            self.dev = Some(Device::Tun(Tun::from_flow(
                flow.clone(),
                self.stats.clone(),
            )));
        }
        self.is_established |= self.dev.is_some();

        self.is_stale = !self.platform.is_applied(&net_cfg);
        self.net_cfg = Some(net_cfg);
        self.update_network_info();

        Ok(())
    }

    async fn set_handle(&mut self, handle: Handle) -> Result<()> {
        match (handle, &self.dev) {
            (Handle::Tun(handle), Some(Device::Tun(tun))) => {
                debug!("Swapping the TUN device");
                tun.swap(handle)?;
            }
            (Handle::Tun(handle), _) => {
                let tun = Tun::new(handle, self.stats.clone())?;
                self.stop_device().await;
                self.dev = Some(Device::Tun(tun));
            }
            #[cfg(target_os = "linux")]
            (Handle::Kernel(handle), _) => {
                self.stop_device().await;
                self.stats.set_source(Some(Box::new({
                    let handle = handle.clone();
                    move || Some(handle.get_stats().ok()?.into())
                })));
                self.dev = Some(Device::Kernel(handle));
            }
        }

        Ok(())
    }

    fn get_state(&self) -> State {
        if self.transport.is_none() {
            return match self.state {
                State::Connected => State::Reconnecting,
                state => state,
            };
        }

        if self.net_cfg.is_none() || self.is_incomplete || !self.network_rx.borrow().is_available {
            return State::Reconnecting;
        }

        if self.status_rx.borrow().is_connected {
            State::Connected
        } else if self.state == State::Connecting {
            State::Connecting
        } else {
            State::Reconnecting
        }
    }

    fn update_state(&mut self) {
        self.state = self.get_state();

        let status = self.status_rx.borrow().clone();
        if status.revision >= self.applied {
            self.revision = self.applied;
        }

        self.stats.set_state(self.state as u32, self.revision);
        self.stats
            .set_gateways(status.gateways, status.connected_gateways);

        let err = self
            .err
            .clone()
            .or(status.err)
            .or_else(|| self.degraded_err.clone());

        let cur = Some((self.state, err.clone(), self.revision));
        if self.sent == cur {
            return;
        }

        debug!(
            "Tunnel state: {:?} revision: {} err: {:?}",
            self.state, self.revision, err
        );

        self.sent = cur;
        self.host.send_state(self.state, err, self.revision);
    }

    async fn stop_transport(&mut self) {
        if let Some(transport) = self.transport.take() {
            transport.stop().await;
        }

        self.ctx.status_tx.send_replace(TransportStatus::default());
    }

    async fn close(mut self) {
        debug!("Closing dev controller");

        self.platform.reset();

        if tokio::time::timeout(TRANSPORT_CLOSE_TIMEOUT, self.stop_transport())
            .await
            .is_err()
        {
            warn!("Timed out closing the transport");
        }

        if let Some(dev) = self.dev.take() {
            dev.close();
        }

        debug!("Closed dev controller");
    }
}

fn get_sync_delay(repairs: u32) -> Duration {
    SYNC_DELAY
        .saturating_mul(1 << repairs.saturating_sub(MAX_FAST_REPAIRS).min(16))
        .min(SYNC_DELAY_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_sync_delay() {
        for (repairs, secs) in [(0, 1), (5, 1), (6, 2), (8, 8), (11, 60), (u32::MAX, 60)] {
            assert_eq!(get_sync_delay(repairs), Duration::from_secs(secs));
        }
    }
}
