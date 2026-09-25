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
mod tls;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::BytesMut;
use ipnetwork::IpNetwork;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::{Config, Gateway};
use crate::errors::{Code, Error, Result};
use crate::host::{Host, Request, Response, lock};
use crate::network::{NetworkState, NetworkWatcher};
use crate::profile::Profile;
use crate::socket::bind_udp;
use crate::transport::TransportStatus;
use crate::tun::{Tun, get_destination};

const PACKET_BUF_SIZE: usize = 4096;
const READ_BUF_SIZE: usize = 64 * 1024;

const MIN_PACKET_SIZE: usize = 20;

const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const INITIAL_MTU: u16 = 1280;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCESS_TOKEN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
struct GatewayConfig {
    id: String,
    hostname: String,
    addresses: Vec<IpAddr>,
    port: u16,
    keepalive_seconds: u16,
    cidrs: Vec<IpNetwork>,
}

impl GatewayConfig {
    fn requires_reconnect(&self, other: &GatewayConfig) -> bool {
        self.hostname != other.hostname
            || self.addresses != other.addresses
            || self.port != other.port
            || self.keepalive_seconds != other.keepalive_seconds
    }
}

struct GatewayConn {
    conn: RwLock<Option<quinn::Connection>>,
    err: Mutex<Option<Error>>,
}

impl GatewayConn {
    fn get(&self) -> Option<quinn::Connection> {
        self.conn.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set(&self, conn: Option<quinn::Connection>) {
        *self.conn.write().unwrap_or_else(|e| e.into_inner()) = conn;
    }

    fn set_err(&self, err: Option<Error>) {
        *lock(&self.err) = err;
    }
}

struct Route {
    cidr: IpNetwork,
    gw: Arc<GatewayConn>,
}

struct QuicGateway {
    cfg: GatewayConfig,
    conn: Arc<GatewayConn>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

struct EngineCtx {
    host: Arc<Host>,
    tun: Tun,
    profile: Profile,
    endpoint: quinn::Endpoint,
    tls: Arc<QuicClientConfig>,
    routes: RwLock<Vec<Route>>,
    gws: Mutex<Vec<Arc<GatewayConn>>>,
    network_tx: watch::Sender<NetworkState>,
    status_tx: watch::Sender<TransportStatus>,
}

pub struct QuicEngine {
    ctx: Arc<EngineCtx>,
    gws: HashMap<String, QuicGateway>,
    reader: JoinHandle<()>,
    cancel: CancellationToken,
}

impl QuicEngine {
    pub fn new(
        host: Arc<Host>,
        tun: Tun,
        cfg: &Config,
        profile: &Profile,
        network: &NetworkState,
        status_tx: watch::Sender<TransportStatus>,
    ) -> Result<QuicEngine> {
        debug!("Creating a new QUIC engine");

        let sock = bind_udp(&host, profile)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| Error::internal("Could not find the async runtime"))?;

        let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock, runtime)
            .map_err(|e| Error::transport(format!("Could not create the QUIC endpoint: {e}")))?;

        let tls = tls::get_client_config(tls::is_insecure())?;

        let (network_tx, _) = watch::channel(network.clone());

        let ctx = Arc::new(EngineCtx {
            host,
            tun: tun.clone(),
            profile: profile.clone(),
            endpoint,
            tls,
            routes: RwLock::new(Vec::new()),
            gws: Mutex::new(Vec::new()),
            network_tx,
            status_tx,
        });

        let cancel = CancellationToken::new();

        let reader = tokio::spawn(run_tun_read_loop(ctx.clone(), tun, cancel.clone()));

        let mut ret = QuicEngine {
            ctx,
            gws: HashMap::new(),
            reader,
            cancel,
        };

        ret.update(cfg);

        debug!("QUIC engine is now running");

        Ok(ret)
    }

    pub fn update(&mut self, cfg: &Config) {
        let mut desired: HashMap<String, GatewayConfig> = HashMap::new();
        for gw in &cfg.gateways {
            match get_gateway_config(cfg, gw) {
                Some(gw) => {
                    desired.insert(gw.id.clone(), gw);
                }
                None => debug!("Skipping Gateway without QUICv0 info: {}", gw.id),
            }
        }

        let ids: Vec<String> = self.gws.keys().cloned().collect();
        for id in ids {
            let remove = match desired.get(&id) {
                None => true,
                Some(gw) => self.gws[&id].cfg.requires_reconnect(gw),
            };

            if remove {
                debug!("Removing QUIC gw: {id}");
                if let Some(gw) = self.gws.remove(&id) {
                    gw.close();
                }
            }
        }

        for (id, gw_cfg) in desired {
            match self.gws.get_mut(&id) {
                Some(gw) => {
                    gw.cfg = gw_cfg;
                }
                None => {
                    debug!("Adding QUIC gw: {id}");
                    let gw = QuicGateway::new(self.ctx.clone(), gw_cfg);
                    self.gws.insert(id, gw);
                }
            }
        }

        self.rebuild_routes();
    }

    fn rebuild_routes(&self) {
        let mut routes: Vec<Route> = Vec::new();
        for gw in self.gws.values() {
            for cidr in &gw.cfg.cidrs {
                routes.push(Route {
                    cidr: *cidr,
                    gw: gw.conn.clone(),
                });
            }
        }

        routes.sort_by_key(|r| std::cmp::Reverse(r.cidr.prefix()));

        *self.ctx.routes.write().unwrap_or_else(|e| e.into_inner()) = routes;
        *lock(&self.ctx.gws) = self.gws.values().map(|gw| gw.conn.clone()).collect();

        self.ctx.update_status();
    }

    pub fn set_network(&self, network: &NetworkState) {
        let cur = self.ctx.network_tx.borrow().clone();
        if cur == *network {
            return;
        }

        if network.is_available && network.generation != cur.generation {
            debug!("The underlying network has changed. Rebinding the QUIC endpoint");
            match bind_udp(&self.ctx.host, &self.ctx.profile) {
                Ok(sock) => {
                    if let Err(err) = self.ctx.endpoint.rebind(sock) {
                        warn!("Could not rebind the QUIC endpoint: {err}");
                    }
                }
                Err(err) => warn!("Could not create a new QUIC socket: {err}"),
            }
        }

        self.ctx.network_tx.send_replace(network.clone());
    }

    pub async fn stop(mut self) {
        debug!("Closing QUIC engine");

        self.cancel.cancel();

        for (_, gw) in self.gws.drain() {
            gw.close();
            let _ = gw.task.await;
        }

        let _ = (&mut self.reader).await;

        self.ctx.endpoint.close(0u32.into(), b"");
        let _ =
            tokio::time::timeout(Duration::from_millis(500), self.ctx.endpoint.wait_idle()).await;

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

        let task = tokio::spawn(run_gateway(ctx, conn.clone(), cfg.clone(), cancel.clone()));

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
        if let Some(conn) = self.conn.get() {
            conn.close(0u32.into(), b"");
        }
        self.conn.set(None);
    }
}

impl EngineCtx {
    fn get_conn(&self, dst: &IpAddr) -> Option<quinn::Connection> {
        let routes = self.routes.read().unwrap_or_else(|e| e.into_inner());
        let route = routes.iter().find(|r| r.cidr.contains(*dst))?;
        route.gw.get()
    }

    fn update_status(&self) {
        let gws = lock(&self.gws);

        let mut ret = TransportStatus {
            gateways: gws.len() as u32,
            ..Default::default()
        };

        for gw in gws.iter() {
            if gw.get().is_some() {
                ret.connected_gateways += 1;
            } else if let Some(err) = lock(&gw.err).clone() {
                ret.err = Some(err);
            }
        }

        self.status_tx.send_if_modified(|cur| {
            if *cur == ret {
                return false;
            }
            *cur = ret;
            true
        });
    }

    fn get_client_config(&self, cfg: &GatewayConfig) -> quinn::ClientConfig {
        let keepalive = if cfg.keepalive_seconds == 0 {
            DEFAULT_KEEPALIVE
        } else {
            Duration::from_secs(cfg.keepalive_seconds as u64)
        };

        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .max_idle_timeout(IDLE_TIMEOUT.try_into().ok())
            .keep_alive_interval(Some(keepalive.min(IDLE_TIMEOUT / 2)))
            .initial_mtu(INITIAL_MTU)
            .receive_window(self.profile.quic_receive_window.into())
            .stream_receive_window(self.profile.quic_stream_receive_window.into())
            .send_window(self.profile.quic_send_window)
            .datagram_receive_buffer_size(Some(self.profile.quic_datagram_receive_buffer_size))
            .datagram_send_buffer_size(self.profile.quic_datagram_send_buffer_size);

        let mut ret = quinn::ClientConfig::new(self.tls.clone());
        ret.transport_config(Arc::new(transport));

        ret
    }

    async fn get_access_token(&self) -> Result<zeroize::Zeroizing<String>> {
        match self
            .host
            .do_request(Request::GetAccessToken, ACCESS_TOKEN_TIMEOUT)
            .await?
        {
            Response::GetAccessToken { access_token } => Ok(access_token),
            _ => Err(Error::internal("Invalid response type")),
        }
    }

    async fn connect(&self, cfg: &GatewayConfig) -> Result<quinn::Connection> {
        let addrs = resolve(cfg).await?;

        let access_token = self.get_access_token().await?;

        let mut last_err =
            Error::transport(format!("Could not find any address of the gw: {}", cfg.id));

        for addr in addrs {
            let server_name = if cfg.hostname.is_empty() {
                addr.ip().to_string()
            } else {
                cfg.hostname.clone()
            };

            debug!("Connecting to gw: {} addr: {addr}", cfg.id);

            let res = tokio::time::timeout(CONNECT_TIMEOUT, async {
                let conn = self
                    .endpoint
                    .connect_with(self.get_client_config(cfg), addr, &server_name)
                    .map_err(|e| {
                        Error::transport(format!("Could not dial QUIC gw: {}: {e}", cfg.id))
                    })?
                    .await
                    .map_err(|e| {
                        Error::transport(format!("Could not dial QUIC gw: {}: {e}", cfg.id))
                    })?;

                if let Err(err) = do_init(&conn, &access_token).await {
                    debug!("Closing the QUIC conn of the uninitialized gw: {}", cfg.id);
                    conn.close(0u32.into(), b"");
                    return Err(err);
                }

                Ok(conn)
            })
            .await;

            match res {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(err)) => last_err = err,
                Err(_) => {
                    last_err = Error::new(
                        Code::Timeout,
                        format!("Timed out connecting to the QUIC gw: {}", cfg.id),
                    )
                }
            }
        }

        Err(last_err)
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

async fn resolve(cfg: &GatewayConfig) -> Result<Vec<SocketAddr>> {
    if !cfg.hostname.is_empty() {
        let res = tokio::time::timeout(
            RESOLVE_TIMEOUT,
            tokio::net::lookup_host((cfg.hostname.as_str(), cfg.port)),
        )
        .await;

        match res {
            Ok(Ok(addrs)) => {
                let ret: Vec<SocketAddr> = addrs.collect();
                if !ret.is_empty() {
                    return Ok(ret);
                }
            }
            Ok(Err(err)) => debug!("Could not resolve the gw hostname: {}: {err}", cfg.hostname),
            Err(_) => debug!("Timed out resolving the gw hostname: {}", cfg.hostname),
        }
    }

    if cfg.addresses.is_empty() {
        return Err(Error::transport(format!(
            "Could not resolve the address of the gw: {}",
            cfg.id
        )));
    }

    Ok(cfg
        .addresses
        .iter()
        .map(|addr| SocketAddr::new(*addr, cfg.port))
        .collect())
}

fn get_gateway_config(cfg: &Config, gw: &Gateway) -> Option<GatewayConfig> {
    let quicv0 = gw.quicv0.as_ref()?;

    Some(GatewayConfig {
        id: gw.id.clone(),
        hostname: gw.hostname.clone(),
        addresses: gw.addresses.clone(),
        port: quicv0.port,
        keepalive_seconds: quicv0.keepalive_seconds,
        cidrs: cfg.get_gateway_cidrs(gw),
    })
}

async fn run_gateway(
    ctx: Arc<EngineCtx>,
    gw: Arc<GatewayConn>,
    cfg: GatewayConfig,
    cancel: CancellationToken,
) {
    let mut network = NetworkWatcher::new(ctx.network_tx.subscribe());
    let mut attempt = 0;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = network.wait_available() => {}
        }

        let generation = network.get_generation();

        let res = tokio::select! {
            _ = cancel.cancelled() => return,
            res = ctx.connect(&cfg) => res,
        };

        let conn = match res {
            Ok(conn) => conn,
            Err(err) => {
                debug!(
                    "Could not connect to gw: {}: {err}. Trying again...",
                    cfg.id
                );
                gw.set_err(Some(err));
                ctx.update_status();

                attempt += 1;
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = network.wait_reconnect(attempt) => {}
                }
                continue;
            }
        };

        debug!("Successfully connected to gw: {}", cfg.id);

        attempt = 0;
        gw.set_err(None);
        gw.set(Some(conn.clone()));
        ctx.update_status();

        tokio::select! {
            _ = cancel.cancelled() => {
                conn.close(0u32.into(), b"");
                gw.set(None);
                return;
            }
            _ = run_receive_loop(&ctx, &conn) => {
                debug!("Disconnected from gw: {}: {:?}", cfg.id, conn.close_reason());
            }
            _ = wait_network_changed(&mut network, generation) => {
                debug!("The underlying network has changed. Reconnecting gw: {}", cfg.id);
                conn.close(0u32.into(), b"");
            }
        }

        gw.set(None);
        ctx.update_status();

        if network.get_generation() == generation {
            attempt += 1;
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = network.wait_reconnect(attempt) => {}
            }
        }
    }
}

async fn wait_network_changed(network: &mut NetworkWatcher, generation: u64) {
    loop {
        match network.changed().await {
            None => return std::future::pending().await,
            Some(st) if st.generation != generation || !st.is_available => return,
            Some(_) => {}
        }
    }
}

async fn run_receive_loop(ctx: &EngineCtx, conn: &quinn::Connection) {
    loop {
        let pkt = match conn.read_datagram().await {
            Ok(pkt) => pkt,
            Err(err) => {
                debug!("Could not receive msg: {err}");
                return;
            }
        };

        if pkt.len() <= MIN_PACKET_SIZE {
            debug!("Invalid length of received msg");
            continue;
        }

        if ctx.tun.write(&pkt).await.is_err() {
            return;
        }
    }
}

async fn run_tun_read_loop(ctx: Arc<EngineCtx>, mut tun: Tun, cancel: CancellationToken) {
    let mut buf = BytesMut::with_capacity(READ_BUF_SIZE);

    loop {
        buf.reserve(PACKET_BUF_SIZE);
        buf.resize(PACKET_BUF_SIZE, 0);

        let n = tokio::select! {
            _ = cancel.cancelled() => return,
            res = tun.read(&mut buf[..]) => match res {
                Ok(n) => n,
                Err(_) => return,
            },
        };

        buf.truncate(n);
        let pkt = buf.split().freeze();

        let Some(conn) = get_destination(&pkt).and_then(|dst| ctx.get_conn(&dst)) else {
            ctx.tun.stats().add_dropped();
            continue;
        };

        if let Err(err) = conn.send_datagram(pkt) {
            ctx.tun.stats().add_dropped();
            debug!("Could not send datagram msg: {err}");
        }
    }
}
