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

mod msg;
mod socket;
mod tls;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ipnetwork::IpNetwork;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::clock::SuspendDetector;
#[cfg(windows)]
use crate::clock::TimerResolution;
use crate::config::{Config, Gateway};
use crate::errors::{Code, Error, Result};
use crate::host::{Request, Response, lock};
use crate::network::{get_backoff, get_reconnect_backoff, wait_reconnect};
use crate::resolve::Resolver;
use crate::routes::RouteTable;
use crate::transport::{TransportCtx, TransportStatus, get_no_gateway_err};
use crate::tun::{IpPacket, MAX_WRITE_PACKETS, PACKET_BUF_SIZE, Tun};

use socket::QuicSocket;

pub use msg::MAX_ACCESS_TOKEN_LEN;
pub use tls::{TLSOpts, get_client_config};

const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

// UDP_MTU is enough for a datagram that carries a packet of the largest
// supported MTU. It is fragmented by the networks whose MTU is lower.
const UDP_MTU: u16 = 1350;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
// The timeout of an address whenever there are other ones to be tried.
const CONNECT_TIMEOUT_NEXT: Duration = Duration::from_secs(4);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
// The timeout of resolving the hostname whenever the addresses are known.
const RESOLVE_TIMEOUT_ADDRS: Duration = Duration::from_secs(3);
const ACCESS_TOKEN_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

// An access token is shared by the Gateways that connect at the same time.
const ACCESS_TOKEN_TTL: Duration = Duration::from_secs(5);

// The time to wait for a packet of the Gateway after the endpoint is rebound.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(3);

// The Gateway closes the connection if the device is suspended for longer.
const SUSPEND_TIMEOUT: Duration = Duration::from_secs(25);

// The backoff is only reset once a connection has been up for this period.
const STABLE_PERIOD: Duration = Duration::from_secs(10);

const UNAUTHENTICATED_BACKOFF_MIN: Duration = Duration::from_secs(15);
const UNAUTHENTICATED_BACKOFF_MAX: Duration = Duration::from_secs(300);

const MAX_READS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct GatewayConfig {
    id: String,
    hostname: String,
    addresses: Vec<IpAddr>,
    port: u16,
    keepalive_seconds: u16,
    mtu: usize,
    cidrs: Vec<IpNetwork>,
}

impl GatewayConfig {
    fn requires_reconnect(&self, other: &GatewayConfig) -> bool {
        let get_addrs =
            |cfg: &GatewayConfig| -> HashSet<IpAddr> { cfg.addresses.iter().copied().collect() };

        self.hostname != other.hostname
            || self.port != other.port
            || self.keepalive_seconds != other.keepalive_seconds
            || self.mtu != other.mtu
            || get_addrs(self) != get_addrs(other)
    }
}

struct GatewayConn {
    conn: RwLock<Option<ActiveConn>>,
    err: Mutex<Option<Error>>,
}

struct ActiveConn {
    conn: quinn::Connection,
    datagram_buffer_size: usize,
}

impl GatewayConn {
    fn is_connected(&self) -> bool {
        self.conn
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    fn set(&self, conn: Option<ActiveConn>) {
        *self.conn.write().unwrap_or_else(|e| e.into_inner()) = conn;
    }

    fn set_err(&self, err: Option<Error>) {
        *lock(&self.err) = err;
    }

    // send drops the packet if the datagram buffer exceeds its limit, which
    // decreases as more Gateways are added.
    fn send(&self, pkt: Bytes, max_buffer_size: usize) -> bool {
        match &*self.conn.read().unwrap_or_else(|e| e.into_inner()) {
            Some(cur) => {
                let used = || {
                    cur.datagram_buffer_size
                        .saturating_sub(cur.conn.datagram_send_buffer_space())
                };
                if cur.datagram_buffer_size > max_buffer_size
                    && used() + pkt.len() > max_buffer_size
                {
                    return false;
                }

                cur.conn.send_datagram(pkt).is_ok()
            }
            None => false,
        }
    }
}

struct QuicGateway {
    cfg: GatewayConfig,
    conn: Arc<GatewayConn>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Epoch {
    // Binds is incremented whenever the endpoint is rebound.
    binds: u64,
    // Resets is incremented whenever all the connections must be replaced.
    resets: u64,
    // Retries is incremented whenever the pending backoffs must be skipped.
    retries: u64,
}

struct AccessToken {
    ret: Result<Arc<Zeroizing<String>>>,
    generation: u64,
    created_at: Instant,
}

struct EngineCtx {
    ctx: TransportCtx,
    tun: Tun,
    endpoint: quinn::Endpoint,
    routes: RwLock<RouteTable<Arc<GatewayConn>>>,
    gws: Mutex<Vec<Arc<GatewayConn>>>,
    gateways: AtomicUsize,
    revision: AtomicU64,
    access_token: tokio::sync::Mutex<Option<AccessToken>>,
    // The access tokens of the previous generations must not be used.
    access_token_generation: AtomicU64,
    epoch_tx: watch::Sender<Epoch>,
    suspend: Mutex<SuspendDetector>,
    dead: Arc<Notify>,
}

pub struct QuicEngine {
    ctx: Arc<EngineCtx>,
    gws: HashMap<String, QuicGateway>,
    reader: JoinHandle<()>,
    watcher: JoinHandle<()>,
    cancel: CancellationToken,
    #[cfg(windows)]
    _timer_resolution: TimerResolution,
}

impl QuicEngine {
    pub fn new(ctx: TransportCtx, tun: Tun, cfg: &Config) -> Result<QuicEngine> {
        debug!("Creating a new QUIC engine");

        let dead = Arc::new(Notify::new());
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            QuicSocket::bind(&ctx.host, &ctx.profile, dead.clone())?,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| Error::transport(format!("Could not create the QUIC endpoint: {e}")))?;

        let ctx = Arc::new(EngineCtx {
            ctx,
            tun: tun.clone(),
            endpoint,
            routes: RwLock::new(RouteTable::default()),
            gws: Mutex::new(Vec::new()),
            gateways: AtomicUsize::new(0),
            revision: AtomicU64::new(0),
            access_token: tokio::sync::Mutex::new(None),
            access_token_generation: AtomicU64::new(0),
            epoch_tx: watch::Sender::new(Epoch::default()),
            suspend: Mutex::new(SuspendDetector::new()),
            dead,
        });

        let cancel = CancellationToken::new();

        let reader = tokio::spawn(run_tun_read_loop(ctx.clone(), tun, cancel.clone()));
        let watcher = tokio::spawn(run_network_loop(ctx.clone(), cancel.clone()));

        let mut ret = QuicEngine {
            ctx,
            gws: HashMap::new(),
            reader,
            watcher,
            cancel,
            #[cfg(windows)]
            _timer_resolution: TimerResolution::new(),
        };

        ret.update(cfg);

        debug!("QUIC engine is now running");

        Ok(ret)
    }

    pub fn update(&mut self, cfg: &Config) {
        let mut desired: Vec<GatewayConfig> = Vec::new();
        for gw in &cfg.gateways {
            match get_gateway_config(cfg, gw) {
                Some(gw) => desired.push(gw),
                None => debug!("Skipping Gateway without QUICv0 info: {}", gw.id),
            }
        }

        self.gws.retain(|id, gw| {
            let keep = desired
                .iter()
                .any(|cfg| cfg.id == *id && !gw.cfg.requires_reconnect(cfg));
            if !keep {
                debug!("Removing QUIC gw: {id}");
                gw.close();
            }
            keep
        });

        self.ctx.reset_access_token();

        self.ctx.gateways.store(desired.len(), Ordering::Relaxed);
        self.ctx.revision.store(cfg.revision, Ordering::Relaxed);

        let mut routes = RouteTable::default();
        let mut conns = Vec::with_capacity(desired.len());

        for gw_cfg in desired {
            let id = gw_cfg.id.clone();

            let gw = self.gws.entry(id).or_insert_with_key(|id| {
                debug!("Adding QUIC gw: {id}");
                QuicGateway::new(self.ctx.clone(), gw_cfg.clone())
            });

            for cidr in &gw_cfg.cidrs {
                if !routes.insert(cidr, gw.conn.clone()) {
                    warn!(
                        "The CIDR: {cidr} of the gw: {} already belongs to another one",
                        gw_cfg.id
                    );
                }
            }
            conns.push(gw.conn.clone());
            gw.cfg = gw_cfg;
        }

        *self.ctx.routes.write().unwrap_or_else(|e| e.into_inner()) = routes;
        *lock(&self.ctx.gws) = conns;

        self.ctx.epoch_tx.send_modify(|epoch| epoch.retries += 1);
        self.ctx.update_status();
    }

    // wait_closed waits until the engine unexpectedly exits.
    pub async fn wait_closed(&mut self) {
        tokio::select! {
            _ = &mut self.reader => {}
            _ = &mut self.watcher => {}
        }
    }

    pub async fn stop(mut self) {
        debug!("Closing QUIC engine");

        self.cancel.cancel();

        for (_, gw) in self.gws.drain() {
            gw.close();
            let _ = gw.task.await;
        }

        for task in [self.reader, self.watcher] {
            if !task.is_finished() {
                let _ = task.await;
            }
        }

        self.ctx.endpoint.close(0u32.into(), b"");
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, self.ctx.endpoint.wait_idle()).await;

        debug!("QUIC engine closed");
    }
}

impl QuicGateway {
    fn new(ctx: Arc<EngineCtx>, cfg: GatewayConfig) -> QuicGateway {
        let conn = Arc::new(GatewayConn {
            conn: RwLock::new(None),
            err: Mutex::new(None),
        });

        let cancel = CancellationToken::new();

        let task = tokio::spawn({
            let runner = GatewayRunner {
                ctx,
                gw: conn.clone(),
                cfg: cfg.clone(),
            };
            let cancel = cancel.clone();
            async move {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = runner.run() => {}
                }
            }
        });

        QuicGateway {
            cfg,
            conn,
            cancel,
            task,
        }
    }

    fn close(&self) {
        debug!("Closing gw: {}", self.cfg.id);
        self.cancel.cancel();

        let conn = self
            .conn
            .conn
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(cur) = conn {
            cur.conn.close(0u32.into(), b"");
        }
    }
}

impl EngineCtx {
    fn get_datagram_buffer_size(&self) -> usize {
        self.ctx
            .profile
            .get_quic_datagram_buffer_size(self.gateways.load(Ordering::Relaxed))
    }

    fn get_gateway(&self, ip: &IpAddr) -> Option<Arc<GatewayConn>> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(ip)
            .cloned()
    }

    fn is_owner(&self, gw: &Arc<GatewayConn>, ip: &IpAddr) -> bool {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(ip)
            .is_some_and(|owner| Arc::ptr_eq(owner, gw))
    }

    fn update_status(&self) {
        let gws = lock(&self.gws);

        let mut ret = TransportStatus {
            revision: self.revision.load(Ordering::Relaxed),
            gateways: gws.len() as u32,
            ..Default::default()
        };

        if gws.is_empty() {
            ret.err = Some(get_no_gateway_err());
        }

        for gw in gws.iter() {
            if gw.is_connected() {
                ret.connected_gateways += 1;
                continue;
            }

            let err = lock(&gw.err).clone();
            let is_unauthenticated = |err: &Option<Error>| {
                err.as_ref()
                    .is_some_and(|e| e.code() == Code::Unauthenticated)
            };
            if ret.err.is_none() || (is_unauthenticated(&err) && !is_unauthenticated(&ret.err)) {
                ret.err = err;
            }
        }

        ret.is_connected = ret.connected_gateways > 0;

        self.ctx.status_tx.send_if_modified(|cur| {
            if *cur == ret {
                return false;
            }
            *cur = ret;
            true
        });
    }

    // check_suspended replaces all the connections if the device has been
    // suspended for so long that the Gateways have already closed them.
    fn check_suspended(&self) {
        let suspended = lock(&self.suspend).check();
        if suspended < SUSPEND_TIMEOUT {
            return;
        }

        debug!("The device has been suspended for {suspended:?}. Reconnecting the gws");
        self.epoch_tx.send_modify(|epoch| {
            epoch.resets += 1;
            epoch.retries += 1;
        });
    }

    fn rebind(&self) -> Result<()> {
        let sock = QuicSocket::bind(&self.ctx.host, &self.ctx.profile, self.dead.clone())?;
        self.endpoint
            .rebind_abstract(sock)
            .map_err(|e| Error::platform(format!("Could not rebind the QUIC endpoint: {e}")))
    }

    // get_access_token coalesces the requests of the Gateways that connect at
    // the same time.
    async fn get_access_token(&self) -> Result<Arc<Zeroizing<String>>> {
        let mut cur = self.access_token.lock().await;
        let generation = self.access_token_generation.load(Ordering::SeqCst);

        if let Some(cur) = cur.as_ref()
            && cur.generation == generation
            && cur.created_at.elapsed() < ACCESS_TOKEN_TTL
        {
            return cur.ret.clone();
        }

        let ret = match self
            .ctx
            .host
            .do_request(Request::GetAccessToken, ACCESS_TOKEN_TIMEOUT)
            .await
        {
            Ok(Response::GetAccessToken { access_token }) => Ok(Arc::new(access_token)),
            Ok(_) => Err(Error::internal("Invalid response type")),
            Err(err) => Err(err),
        };

        *cur = Some(AccessToken {
            ret: ret.clone(),
            generation,
            created_at: Instant::now(),
        });

        ret
    }

    // reset_access_token also discards the result of the pending request.
    fn reset_access_token(&self) {
        self.access_token_generation.fetch_add(1, Ordering::SeqCst);
    }
}

struct GatewayRunner {
    ctx: Arc<EngineCtx>,
    gw: Arc<GatewayConn>,
    cfg: GatewayConfig,
}

impl GatewayRunner {
    async fn run(&self) {
        let mut network_rx = self.ctx.ctx.network_rx.clone();
        let mut epoch_rx = self.ctx.epoch_tx.subscribe();
        let mut attempt = 0;

        loop {
            if network_rx.wait_for(|s| s.is_available).await.is_err() {
                return;
            }

            let epoch = *epoch_rx.borrow_and_update();

            // A connection cannot be migrated until it is established.
            let res = tokio::select! {
                res = self.connect() => res,
                _ = wait_epoch(&mut epoch_rx, |cur| {
                    cur.binds != epoch.binds || cur.resets != epoch.resets
                }) => {
                    debug!("The underlying network has changed. Reconnecting gw: {}", self.cfg.id);
                    attempt = 0;
                    continue;
                }
            };

            let is_unauthenticated = match res {
                Ok(cur) => {
                    debug!("Successfully connected to gw: {}", self.cfg.id);

                    let conn = cur.conn.clone();

                    let connected_at = Instant::now();
                    self.gw.set_err(None);
                    self.gw.set(Some(cur));
                    self.ctx.update_status();

                    let is_lost = self.run_conn(&conn, &mut epoch_rx, epoch).await;

                    debug!(
                        "Disconnected from gw: {}: {:?}",
                        self.cfg.id,
                        conn.close_reason()
                    );

                    self.gw.set(None);
                    conn.close(0u32.into(), b"");
                    self.ctx.update_status();

                    if !is_lost || connected_at.elapsed() >= STABLE_PERIOD {
                        attempt = 0;
                    }
                    if !is_lost {
                        continue;
                    }

                    false
                }
                Err(err) => {
                    debug!(
                        "Could not connect to gw: {}: {err}. Trying again...",
                        self.cfg.id
                    );

                    let ret = err.code() == Code::Unauthenticated;
                    self.gw.set_err(Some(err));
                    self.ctx.update_status();
                    ret
                }
            };

            attempt += 1;
            let backoff = if is_unauthenticated {
                get_backoff(
                    attempt,
                    UNAUTHENTICATED_BACKOFF_MIN,
                    UNAUTHENTICATED_BACKOFF_MAX,
                )
            } else {
                get_reconnect_backoff(attempt)
            };

            tokio::select! {
                _ = wait_reconnect(&mut network_rx, backoff) => {}
                _ = wait_epoch(&mut epoch_rx, |cur| *cur != epoch) => {}
            }
        }
    }

    // run_conn returns whether the connection is lost. Otherwise, it must be
    // replaced immediately.
    async fn run_conn(
        &self,
        conn: &quinn::Connection,
        epoch_rx: &mut watch::Receiver<Epoch>,
        mut epoch: Epoch,
    ) -> bool {
        let receive = self.run_receive_loop(conn);
        tokio::pin!(receive);

        loop {
            let cur = tokio::select! {
                _ = &mut receive => return true,
                cur = wait_epoch(epoch_rx, |cur| {
                    cur.binds != epoch.binds || cur.resets != epoch.resets
                }) => cur,
            };

            if cur.resets != epoch.resets {
                return false;
            }

            epoch = cur;

            if !Resolver::new(&self.ctx.ctx.host).is_routable(&conn.remote_address()) {
                debug!(
                    "The gw: {} is no longer routable. Reconnecting",
                    self.cfg.id
                );
                return false;
            }

            debug!("Migrating the connection of the gw: {}", self.cfg.id);

            let received = conn.stats().udp_rx.datagrams;
            tokio::select! {
                _ = &mut receive => return true,
                _ = tokio::time::sleep(VERIFY_TIMEOUT) => {}
            }

            if conn.stats().udp_rx.datagrams == received {
                debug!(
                    "Could not migrate the connection of the gw: {}",
                    self.cfg.id
                );
                return false;
            }
        }
    }

    async fn run_receive_loop(&self, conn: &quinn::Connection) {
        let mut pkts: Vec<(Bytes, usize)> = Vec::new();

        loop {
            // The packets that are already received are written at once.
            let res = tokio::select! {
                biased;
                res = conn.read_datagram() => Some(res),
                _ = std::future::ready(()), if !pkts.is_empty() => None,
            };

            let is_lost = match res {
                Some(Ok(pkt)) => {
                    // Every Gateway can only send the packets of its own CIDRs.
                    match IpPacket::parse(&pkt) {
                        Some(ip) if self.ctx.is_owner(&self.gw, &ip.src) => {
                            pkts.push((pkt, ip.len));
                        }
                        _ => self.ctx.tun.stats().add_rx_dropped(1),
                    }

                    if pkts.len() < MAX_WRITE_PACKETS {
                        continue;
                    }
                    false
                }
                Some(Err(err)) => {
                    debug!("Could not receive msg: {err}");
                    true
                }
                None => false,
            };

            if !pkts.is_empty() && self.ctx.tun.write(&pkts).await.is_err() {
                return;
            }
            pkts.clear();

            if is_lost {
                return;
            }

            tokio::task::consume_budget().await;
        }
    }

    fn get_client_config(&self, datagram_buffer_size: usize) -> quinn::ClientConfig {
        let keepalive = if self.cfg.keepalive_seconds == 0 {
            DEFAULT_KEEPALIVE
        } else {
            Duration::from_secs(self.cfg.keepalive_seconds as u64)
        };

        let profile = &self.ctx.ctx.profile;

        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .max_idle_timeout(IDLE_TIMEOUT.try_into().ok())
            .keep_alive_interval(Some(keepalive.min(IDLE_TIMEOUT / 2)))
            .min_mtu(UDP_MTU)
            .initial_mtu(UDP_MTU)
            .mtu_discovery_config(None)
            .receive_window(profile.quic_receive_window.into())
            .stream_receive_window(profile.quic_stream_receive_window.into())
            .send_window(profile.quic_send_window)
            .datagram_receive_buffer_size(Some(datagram_buffer_size))
            .datagram_send_buffer_size(datagram_buffer_size);

        let mut ret = quinn::ClientConfig::new(self.ctx.ctx.tls.clone());
        ret.transport_config(Arc::new(transport));

        ret
    }

    async fn connect(&self) -> Result<ActiveConn> {
        let addrs = self.resolve().await?;

        let mut last_err = Error::transport(format!(
            "Could not find any address of the gw: {}",
            self.cfg.id
        ));

        for (i, addr) in addrs.iter().enumerate() {
            let access_token = self.ctx.get_access_token().await?;

            let timeout = if i + 1 < addrs.len() {
                CONNECT_TIMEOUT_NEXT
            } else {
                CONNECT_TIMEOUT
            };

            debug!("Connecting to gw: {} addr: {addr}", self.cfg.id);

            match tokio::time::timeout(timeout, self.do_connect(*addr, &access_token)).await {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(err)) => last_err = err,
                Err(_) => {
                    last_err = Error::new(
                        Code::Timeout,
                        format!("Timed out connecting to the QUIC gw: {}", self.cfg.id),
                    )
                }
            }
        }

        Err(last_err)
    }

    async fn do_connect(&self, addr: SocketAddr, access_token: &str) -> Result<ActiveConn> {
        let server_name = if self.cfg.hostname.is_empty() {
            addr.ip().to_string()
        } else {
            self.cfg.hostname.clone()
        };

        let dial_err = |e: &dyn std::fmt::Display| {
            Error::transport(format!("Could not dial QUIC gw: {}: {e}", self.cfg.id))
        };

        let datagram_buffer_size = self.ctx.get_datagram_buffer_size();

        let conn = self
            .ctx
            .endpoint
            .connect_with(
                self.get_client_config(datagram_buffer_size),
                addr,
                &server_name,
            )
            .map_err(|e| dial_err(&e))?
            .await
            .map_err(|e| dial_err(&e))?;

        let res = match conn.max_datagram_size() {
            None => Err(Error::transport(format!(
                "The gw does not support datagrams: {}",
                self.cfg.id
            ))),
            Some(size) if size < self.cfg.mtu => Err(Error::transport(format!(
                "The gw: {} does not support the MTU: {}. Its largest datagram is: {size}",
                self.cfg.id, self.cfg.mtu
            ))),
            Some(_) => do_init(&conn, access_token).await,
        };

        if let Err(err) = res {
            debug!(
                "Closing the QUIC conn of the uninitialized gw: {}",
                self.cfg.id
            );
            conn.close(0u32.into(), b"");
            self.ctx.reset_access_token();
            return Err(err);
        }

        Ok(ActiveConn {
            conn,
            datagram_buffer_size,
        })
    }

    // resolve returns the addresses of the hostname followed by the ones that
    // are advertised by the Cluster.
    async fn resolve(&self) -> Result<Vec<SocketAddr>> {
        let mut addrs = Vec::new();

        if !self.cfg.hostname.is_empty() {
            let timeout = if self.cfg.addresses.is_empty() {
                RESOLVE_TIMEOUT
            } else {
                RESOLVE_TIMEOUT_ADDRS
            };

            let res = tokio::time::timeout(
                timeout,
                tokio::net::lookup_host((self.cfg.hostname.as_str(), self.cfg.port)),
            )
            .await;

            match res {
                Ok(Ok(ret)) => addrs.extend(ret),
                Ok(Err(err)) => debug!(
                    "Could not resolve the gw hostname: {}: {err}",
                    self.cfg.hostname
                ),
                Err(_) => debug!("Timed out resolving the gw hostname: {}", self.cfg.hostname),
            }
        }

        addrs.extend(
            self.cfg
                .addresses
                .iter()
                .map(|addr| SocketAddr::new(*addr, self.cfg.port)),
        );

        if addrs.is_empty() {
            return Err(Error::transport(format!(
                "Could not resolve the address of the gw: {}",
                self.cfg.id
            )));
        }

        Ok(Resolver::new(&self.ctx.ctx.host)
            .get_endpoints(&addrs)
            .await
            .addrs)
    }
}

async fn wait_epoch(rx: &mut watch::Receiver<Epoch>, f: impl Fn(&Epoch) -> bool) -> Epoch {
    let ret = rx.wait_for(f).await.ok().map(|ret| *ret);
    match ret {
        Some(ret) => ret,
        None => std::future::pending().await,
    }
}

async fn do_init(conn: &quinn::Connection, access_token: &str) -> Result<()> {
    let init_err = |e: &dyn std::fmt::Display| {
        Error::transport(format!("Could not initialize the gw session: {e}"))
    };

    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| init_err(&e))?;

    let req = msg::encode_init_request(access_token)?;
    send.write_all(&req).await.map_err(|e| init_err(&e))?;

    let mut hdr = [0u8; msg::HDR_SIZE];
    recv.read_exact(&mut hdr).await.map_err(|e| init_err(&e))?;

    let (typ, payload_size) = msg::decode_header(&hdr)?;
    if typ != msg::MSG_TYPE_INIT {
        return Err(Error::transport("Invalid response message type"));
    }

    let mut payload = vec![0u8; payload_size];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| init_err(&e))?;

    let resp_type = msg::decode_init_response(&payload)?;
    if resp_type != msg::INIT_RESPONSE_TYPE_OK {
        return Err(Error::transport(format!(
            "Invalid init gw session response: {resp_type}"
        )));
    }

    let _ = send.finish();

    Ok(())
}

fn get_gateway_config(cfg: &Config, gw: &Gateway) -> Option<GatewayConfig> {
    let quicv0 = gw.quicv0.as_ref()?;

    Some(GatewayConfig {
        id: gw.id.clone(),
        hostname: gw.hostname.clone(),
        addresses: gw
            .get_endpoints(quicv0.port)
            .iter()
            .map(|addr| addr.ip())
            .collect(),
        port: quicv0.port,
        keepalive_seconds: quicv0.keepalive_seconds,
        mtu: cfg.get_mtu() as usize,
        cidrs: cfg.get_gateway_cidrs(gw),
    })
}

// run_network_loop rebinds the endpoint whenever the underlying network
// changes, whenever the host asks for the connections to be verified or whenever
// the current socket is no longer usable.
async fn run_network_loop(ctx: Arc<EngineCtx>, cancel: CancellationToken) {
    let mut network_rx = ctx.ctx.network_rx.clone();
    network_rx.mark_unchanged();
    let mut attempt = 0;

    loop {
        if attempt == 0 {
            tokio::select! {
                _ = cancel.cancelled() => return,
                res = network_rx.changed() => if res.is_err() {
                    return;
                },
                _ = ctx.dead.notified() => {
                    attempt = 1;
                    continue;
                }
            }
        } else {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = wait_reconnect(&mut network_rx, get_reconnect_backoff(attempt)) => {}
            }
        }

        if !network_rx.borrow_and_update().is_available {
            continue;
        }

        debug!("Rebinding the QUIC endpoint");

        ctx.check_suspended();

        match ctx.rebind() {
            Ok(()) => {
                attempt = 0;
                ctx.reset_access_token();
                ctx.epoch_tx.send_modify(|epoch| {
                    epoch.binds += 1;
                    epoch.retries += 1;
                });
            }
            Err(err) => {
                warn!("Could not rebind the QUIC endpoint: {err}");
                attempt += 1;
            }
        }
    }
}

async fn run_tun_read_loop(ctx: Arc<EngineCtx>, mut tun: Tun, cancel: CancellationToken) {
    let mut network_rx = ctx.ctx.network_rx.clone();
    let mut buf = [0u8; PACKET_BUF_SIZE];
    let mut arena = BytesMut::new();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            res = network_rx.wait_for(|s| s.is_available) => if res.is_err() {
                return;
            },
        }

        let mut n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = network_rx.wait_for(|s| !s.is_available) => match res {
                Ok(_) => continue,
                Err(_) => return,
            },
            res = tun.read(&mut buf) => match res {
                Ok(n) => n,
                Err(_) => return,
            },
        };

        ctx.check_suspended();

        let max_buffer_size = ctx.get_datagram_buffer_size();

        for i in 1..=MAX_READS {
            let is_sent = IpPacket::parse(&buf[..n])
                .and_then(|ip| ctx.get_gateway(&ip.dst))
                .is_some_and(|gw| {
                    if arena.capacity() < n {
                        arena.reserve(ctx.ctx.profile.quic_read_buffer_size);
                    }
                    arena.extend_from_slice(&buf[..n]);
                    gw.send(arena.split().freeze(), max_buffer_size)
                });
            if !is_sent {
                tun.stats().add_tx_dropped(1);
            }

            if i == MAX_READS {
                break;
            }

            match tun.try_read(&mut buf) {
                Some(ret) => n = ret,
                None => break,
            }
        }

        tokio::task::consume_budget().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_requires_reconnect() {
        let cfg = GatewayConfig {
            id: "gw-1".to_string(),
            hostname: "gw-1.example.com".to_string(),
            addresses: vec!["1.2.3.4".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            port: 8443,
            keepalive_seconds: 0,
            mtu: 1280,
            cidrs: vec!["10.1.0.0/16".parse().unwrap()],
        };

        let mut other = cfg.clone();
        other.addresses.reverse();
        other.cidrs.clear();
        assert!(!cfg.requires_reconnect(&other));

        other.addresses.pop();
        assert!(cfg.requires_reconnect(&other));

        let mut other = cfg.clone();
        other.port = 443;
        assert!(cfg.requires_reconnect(&other));

        let mut other = cfg.clone();
        other.mtu = 1200;
        assert!(cfg.requires_reconnect(&other));

        let mut other = cfg.clone();
        other.hostname = String::new();
        assert!(cfg.requires_reconnect(&other));
    }
}
