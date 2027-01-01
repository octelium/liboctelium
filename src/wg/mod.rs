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
mod device;
#[cfg(target_os = "linux")]
mod kernel;
mod peer;
mod psk;
mod socket;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::TunnResult;
use gotatun_noise::handshake::parse_handshake_anon;
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_packet::{Packet, PacketBufPool, WgKind};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::clock;
use crate::config::Config;
use crate::errors::{Error, Result};
use crate::host::Host;
use crate::network::{NetworkState, get_reconnect_backoff};
#[cfg(target_os = "linux")]
use crate::platform::KernelHandle;
use crate::profile::Profile;
use crate::resolve::{Endpoints, Resolver};
use crate::routes::RouteTable;
use crate::socket::{is_dead_err, is_transient_recv_err};
use crate::transport::{TransportCtx, TransportStatus, get_no_gateway_err};
use crate::tun::{IpPacket, MAX_WRITE_PACKETS, PACKET_BUF_SIZE, Tun};

use peer::{Keys, Peer, PeerConfig};
use socket::{MAX_DATAGRAM_SIZE, RecvBuffer, SendBatch, WgSocket};

// The number of the handshake messages that are accepted from a single
// address per second.
const HANDSHAKE_RATE_LIMIT: u64 = 100;

// The number of the consecutive reads from the TUN device or the UDP socket
// before the other one gets its turn.
const MAX_READS: usize = 32;

const MIN_INDICES: usize = 64;

const MSG_TYPE_HANDSHAKE_INIT: u8 = 1;
const MSG_TYPE_HANDSHAKE_RESPONSE: u8 = 2;

const PADDING: usize = 16;

type PeerEndpoints = Vec<([u8; 32], Endpoints)>;

pub struct WgEngine {
    cfg_tx: watch::Sender<Arc<WgConfig>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

struct WgConfig {
    revision: u64,
    private_key: Zeroizing<[u8; 32]>,
    peers: Vec<PeerConfig>,
    mtu: usize,
}

impl WgEngine {
    pub fn new(ctx: TransportCtx, tun: Tun, cfg: &Config) -> Result<WgEngine> {
        debug!("Creating a new WireGuard engine");

        let (cfg_tx, cfg_rx) = watch::channel(Arc::new(get_wg_config(cfg)?));
        let cancel = CancellationToken::new();

        let task = tokio::spawn(Runner::new(ctx, tun, cfg_rx).run(cancel.clone()));

        Ok(WgEngine {
            cfg_tx,
            cancel,
            task,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn new_kernel(ctx: TransportCtx, handle: KernelHandle, cfg: &Config) -> Result<WgEngine> {
        debug!("Creating a new WireGuard kernel engine");

        let (cfg_tx, cfg_rx) = watch::channel(Arc::new(get_wg_config(cfg)?));
        let cancel = CancellationToken::new();

        let task = tokio::spawn(kernel::Runner::new(ctx, handle, cfg_rx).run(cancel.clone()));

        Ok(WgEngine {
            cfg_tx,
            cancel,
            task,
        })
    }

    pub fn update(&self, cfg: &Config) -> Result<()> {
        self.cfg_tx.send_replace(Arc::new(get_wg_config(cfg)?));

        Ok(())
    }

    // wait_closed waits until the engine unexpectedly exits.
    pub async fn wait_closed(&mut self) {
        let _ = (&mut self.task).await;
    }

    pub async fn stop(self) {
        debug!("Closing the WireGuard engine");

        self.cancel.cancel();
        if !self.task.is_finished() {
            let _ = self.task.await;
        }

        debug!("WireGuard engine closed");
    }
}

enum Event {
    Closed,
    Config,
    Network,
    Timer,
    Resolved(PeerEndpoints),
    Outgoing(usize),
    Incoming(io::Result<()>),
}

// Runner owns the whole state of the WireGuard device. It is driven by a
// single task. It only wakes up whenever there is a packet to be handled or
// whenever a timer of any peer is due.
struct Runner {
    host: Arc<Host>,
    tun: Tun,
    profile: Profile,
    cfg_rx: watch::Receiver<Arc<WgConfig>>,
    network_rx: watch::Receiver<NetworkState>,
    status_tx: watch::Sender<TransportStatus>,

    cfg: Arc<WgConfig>,
    network: NetworkState,
    keys: Keys,
    peers: Vec<Option<Peer>>,
    slots: HashMap<[u8; 32], usize>,
    routes: RouteTable<usize>,
    // The local session indices of the peers.
    indices: HashMap<u32, usize>,

    sock: Option<WgSocket>,
    recv_buf: Option<RecvBuffer>,
    batch: SendBatch,
    out: Vec<Packet>,
    pool: PacketBufPool<PACKET_BUF_SIZE>,
    tun_pkt: Packet,
    received: Vec<(Packet, usize)>,

    // The time at which the current socket has been bound.
    bound_at: Duration,
    bind_at: Option<Duration>,
    bind_attempt: u32,
    bind_err: Option<Error>,
    send_err: Option<io::ErrorKind>,
    resolver: Option<JoinHandle<PeerEndpoints>>,
    needs_restart: bool,
    is_status_stale: bool,
}

impl Runner {
    fn new(ctx: TransportCtx, tun: Tun, mut cfg_rx: watch::Receiver<Arc<WgConfig>>) -> Runner {
        let TransportCtx {
            host,
            profile,
            mut network_rx,
            status_tx,
            ..
        } = ctx;

        let cfg = cfg_rx.borrow_and_update().clone();
        let network = network_rx.borrow_and_update().clone();
        let pool = PacketBufPool::new_lazy(profile.packet_pool_size);

        Runner {
            host,
            tun,
            profile,
            cfg_rx,
            network_rx,
            status_tx,
            keys: get_keys(&cfg.private_key),
            cfg,
            network,
            peers: Vec::new(),
            slots: HashMap::new(),
            routes: RouteTable::default(),
            indices: HashMap::new(),
            sock: None,
            recv_buf: None,
            batch: SendBatch::new(),
            out: Vec::new(),
            tun_pkt: pool.get(),
            received: Vec::new(),
            pool,
            bound_at: Duration::ZERO,
            bind_at: None,
            bind_attempt: 0,
            bind_err: None,
            send_err: None,
            resolver: None,
            needs_restart: false,
            is_status_stale: true,
        }
    }

    async fn run(mut self, cancel: CancellationToken) {
        self.set_config(self.cfg.clone()).await;

        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        let mut armed: Option<Duration> = None;

        loop {
            if self.is_status_stale {
                self.update_status();
            }

            let deadline = self.get_deadline();
            if let Some(deadline) = deadline
                && armed != Some(deadline)
            {
                sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + deadline.saturating_sub(clock::now()));
            }
            armed = deadline;

            let sock = self.sock.as_ref();

            let ev = tokio::select! {
                _ = cancel.cancelled() => Event::Closed,
                res = self.cfg_rx.changed() => match res {
                    Ok(()) => Event::Config,
                    Err(_) => Event::Closed,
                },
                res = self.network_rx.changed() => match res {
                    Ok(()) => Event::Network,
                    Err(_) => Event::Closed,
                },
                _ = &mut sleep, if deadline.is_some() => {
                    armed = None;
                    Event::Timer
                }
                ret = async {
                    match self.resolver.as_mut() {
                        Some(resolver) => resolver.await.unwrap_or_default(),
                        None => std::future::pending().await,
                    }
                } => Event::Resolved(ret),
                res = self.tun.read(&mut self.tun_pkt), if sock.is_some() => match res {
                    Ok(n) => Event::Outgoing(n),
                    Err(_) => Event::Closed,
                },
                res = async {
                    match (sock, self.recv_buf.as_mut()) {
                        (Some(sock), Some(buf)) => sock.recv(buf).await,
                        _ => std::future::pending().await,
                    }
                } => Event::Incoming(res),
            };

            match ev {
                Event::Closed => break,
                Event::Config => {
                    let cfg = self.cfg_rx.borrow_and_update().clone();
                    self.set_config(cfg).await;
                }
                Event::Network => {
                    let network = self.network_rx.borrow_and_update().clone();
                    self.set_network(network).await;
                }
                Event::Timer => self.handle_timers().await,
                Event::Resolved(ret) => {
                    self.resolver = None;
                    self.set_endpoints(ret).await;
                }
                Event::Outgoing(n) => self.handle_outgoing(n).await,
                Event::Incoming(Ok(())) => {
                    if self.handle_incoming().await.is_err() {
                        break;
                    }
                }
                Event::Incoming(Err(err)) => self.on_recv_err(err),
            }

            tokio::task::consume_budget().await;
        }

        self.abort_resolver();
    }

    async fn set_config(&mut self, cfg: Arc<WgConfig>) {
        let now = clock::now();

        if *cfg.private_key != *self.cfg.private_key {
            debug!("Updating the WireGuard private key");
            self.keys = get_keys(&cfg.private_key);
            self.peers.clear();
            self.slots.clear();
            self.indices.clear();
        }

        self.cfg = cfg.clone();

        for slot in 0..self.peers.len() {
            let is_removed = self.peers[slot]
                .as_ref()
                .is_some_and(|p| !cfg.peers.iter().any(|c| c.public_key == p.cfg.public_key));

            if is_removed && let Some(peer) = self.peers[slot].take() {
                debug!("Removing the WireGuard gw: {}", peer.cfg.id);
                self.slots.remove(&peer.cfg.public_key);
                self.indices.retain(|_, s| *s != slot);
            }
        }

        let mut should_resolve = false;

        for peer_cfg in &cfg.peers {
            let cur = self
                .slots
                .get(&peer_cfg.public_key)
                .and_then(|slot| Some((*slot, self.peers[*slot].as_mut()?)));

            match cur {
                Some((slot, peer)) => {
                    if peer.cfg == *peer_cfg {
                        continue;
                    }

                    debug!("Updating the WireGuard gw: {}", peer_cfg.id);
                    should_resolve |= peer.cfg.endpoints != peer_cfg.endpoints;
                    peer.update(peer_cfg.clone(), now, &mut self.out);
                    self.push(slot).await;
                }
                None => {
                    debug!("Adding the WireGuard gw: {}", peer_cfg.id);
                    should_resolve = true;
                    self.add_peer(peer_cfg.clone(), now);
                }
            }
        }

        self.flush().await;

        self.routes = RouteTable::default();
        for peer_cfg in &cfg.peers {
            if let Some(slot) = self.slots.get(&peer_cfg.public_key) {
                for cidr in &peer_cfg.cidrs {
                    if !self.routes.insert(cidr, *slot) {
                        warn!(
                            "The CIDR: {cidr} of the gw: {} already belongs to another one",
                            peer_cfg.id
                        );
                    }
                }
            }
        }

        for (slot, peer) in self.peers.iter_mut().enumerate() {
            let Some(peer) = peer else {
                continue;
            };

            let dropped = peer.retain_queue(|pkt| {
                IpPacket::parse(pkt).is_some_and(|ip| self.routes.get(&ip.dst) == Some(&slot))
            });
            self.tun.stats().add_tx_dropped(dropped as u64);
        }

        self.is_status_stale = true;

        if self.slots.is_empty() || self.sock.is_none() {
            self.rebind();
        } else if should_resolve {
            self.resolve();
        }
    }

    fn add_peer(&mut self, cfg: PeerConfig, now: Duration) {
        let slot = match self.peers.iter().position(|p| p.is_none()) {
            Some(slot) => slot,
            None => {
                self.peers.push(None);
                self.peers.len() - 1
            }
        };

        self.slots.insert(cfg.public_key, slot);
        self.peers[slot] = Some(Peer::new(cfg, &self.keys, self.profile.wg_queue_size, now));
    }

    async fn set_network(&mut self, network: NetworkState) {
        let is_changed = network.generation != self.network.generation;
        self.network = network;

        if is_changed || self.sock.is_none() {
            self.bind_attempt = 0;
            self.rebind();
            return;
        }

        debug!("Verifying the WireGuard gws");

        let now = clock::now();
        for slot in 0..self.peers.len() {
            if let Some(peer) = &mut self.peers[slot]
                && peer.is_active(now)
            {
                peer.verify(now, &mut self.out);
                self.push(slot).await;
            }
        }
        self.flush().await;
    }

    // rebind replaces the UDP socket. The sessions are kept.
    fn rebind(&mut self) {
        self.sock = None;
        self.recv_buf = None;
        self.bind_at = None;
        self.bind_err = None;
        self.is_status_stale = true;
        self.abort_resolver();

        if !self.network.is_available || self.slots.is_empty() {
            debug!("Suspending the WireGuard engine");
            return;
        }

        debug!("Binding the WireGuard UDP socket");

        match WgSocket::bind(&self.host, &self.profile) {
            Ok(sock) => {
                self.recv_buf = Some(sock.new_recv_buffer(&self.profile));
                self.sock = Some(sock);
                self.bound_at = clock::now();
                self.needs_restart = true;
                self.resolve();
            }
            Err(err) => {
                warn!("Could not bind the WireGuard UDP socket: {err}");
                self.bind_err = Some(err);
                self.schedule_rebind();
            }
        }
    }

    fn schedule_rebind(&mut self) {
        self.bind_attempt += 1;
        self.bind_at = Some(clock::now() + get_reconnect_backoff(self.bind_attempt));
    }

    fn abort_resolver(&mut self) {
        if let Some(resolver) = self.resolver.take() {
            resolver.abort();
        }
    }

    fn resolve(&mut self) {
        self.abort_resolver();

        let host = self.host.clone();
        let peers: Vec<([u8; 32], Vec<SocketAddr>)> = self
            .cfg
            .peers
            .iter()
            .map(|p| (p.public_key, p.endpoints.clone()))
            .collect();

        self.resolver = Some(tokio::spawn(async move {
            let mut resolver = Resolver::new(&host);
            let mut ret = Vec::with_capacity(peers.len());
            for (key, addrs) in peers {
                ret.push((key, resolver.get_endpoints(&addrs).await));
            }
            ret
        }));
    }

    async fn set_endpoints(&mut self, endpoints: PeerEndpoints) {
        let now = clock::now();
        let needs_restart = std::mem::take(&mut self.needs_restart);

        for (key, endpoints) in endpoints {
            let Some(slot) = self.slots.get(&key).copied() else {
                continue;
            };
            let Some(peer) = &mut self.peers[slot] else {
                continue;
            };

            let is_first = !peer.is_resolved();
            let prev = peer.endpoint;
            peer.set_endpoints(endpoints);

            // The Gateways ignore the initiations that immediately follow
            // another one, hence a handshake that has just started is kept.
            if peer.endpoint == prev && peer.is_handshake_sent(self.bound_at) {
                continue;
            }

            if peer.is_active(now) && (needs_restart || is_first || peer.endpoint != prev) {
                peer.restart(now, &mut self.out);
                self.push(slot).await;
            }
        }

        self.flush().await;
        self.is_status_stale = true;
    }

    fn get_connected(&self, now: Duration) -> u32 {
        self.peers
            .iter()
            .flatten()
            .filter(|p| p.is_connected(now))
            .count() as u32
    }

    fn update_status(&mut self) {
        self.is_status_stale = false;

        let now = clock::now();
        let connected_gateways = self.get_connected(now);

        let err = if self.slots.is_empty() {
            Some(get_no_gateway_err())
        } else if let Some(err) = &self.bind_err {
            Some(err.clone())
        } else if !self.is_healthy(now) && self.peers.iter().flatten().any(|p| p.is_failing(now)) {
            Some(Error::transport("Could not reach any Gateway"))
        } else {
            None
        };

        let ret = TransportStatus {
            revision: self.cfg.revision,
            gateways: self.slots.len() as u32,
            connected_gateways,
            is_connected: err.is_none() && self.is_reachable(now),
            err,
        };

        self.status_tx.send_if_modified(|cur| {
            if *cur == ret {
                return false;
            }
            *cur = ret;
            true
        });
    }

    fn get_deadline(&self) -> Option<Duration> {
        if self.sock.is_none() {
            return self.bind_at;
        }

        // The timers are started once the endpoints are known.
        if self.resolver.is_some() && self.needs_restart {
            return None;
        }

        let should_retry = !self.is_healthy(clock::now());
        self.peers
            .iter()
            .flatten()
            .filter_map(|p| p.get_deadline(should_retry))
            .min()
    }

    // is_healthy returns whether any gw is reachable. Otherwise, the ones
    // without a persistent keepalive are also retried.
    fn is_healthy(&self, now: Duration) -> bool {
        self.peers.iter().flatten().any(|p| p.is_healthy(now))
    }

    // is_reachable returns whether any gw is healthy or is only contacted once
    // there is traffic.
    fn is_reachable(&self, now: Duration) -> bool {
        self.peers
            .iter()
            .flatten()
            .any(|p| p.is_healthy(now) || (p.cfg.keepalive.is_none() && !p.is_failing(now)))
    }

    async fn handle_timers(&mut self) {
        let now = clock::now();

        if self.sock.is_none() {
            if self.bind_at.is_some_and(|t| t <= now) {
                self.rebind();
            }
            return;
        }

        let should_retry = !self.is_healthy(now);

        // The keepalives that are due soon are sent along with the current one
        // in order to wake up the radio only once.
        let is_keepalive_due = self
            .peers
            .iter()
            .flatten()
            .filter_map(|p| p.get_keepalive_deadline())
            .any(|t| t <= now);

        for slot in 0..self.peers.len() {
            let Some(peer) = &mut self.peers[slot] else {
                continue;
            };

            if peer.get_deadline(should_retry).is_some_and(|t| t <= now) {
                peer.on_timer(should_retry, now, &mut self.out);
            }

            if is_keepalive_due
                && let Some(keepalive) = peer.cfg.keepalive
                && peer
                    .get_keepalive_deadline()
                    .is_some_and(|t| t <= now + keepalive / 3)
            {
                peer.send_keepalive(now, &mut self.out);
            }

            self.push(slot).await;
        }

        self.flush().await;
        self.is_status_stale = true;
    }

    async fn handle_outgoing(&mut self, mut n: usize) {
        let now = clock::now();

        for i in 1..=MAX_READS {
            let mut pkt = std::mem::replace(&mut self.tun_pkt, self.pool.get());
            pkt.truncate(n);
            self.send_packet(pkt, now).await;

            if i == MAX_READS {
                break;
            }

            match self.tun.try_read(&mut self.tun_pkt) {
                Some(ret) => n = ret,
                None => break,
            }
        }

        self.flush().await;
    }

    async fn send_packet(&mut self, mut pkt: Packet, now: Duration) {
        let peer = IpPacket::parse(&pkt)
            .and_then(|ip| self.routes.get(&ip.dst).copied())
            .and_then(|slot| Some((slot, self.peers[slot].as_mut()?)));

        let Some((slot, peer)) = peer else {
            self.tun.stats().add_tx_dropped(1);
            return;
        };

        pad(&mut pkt, self.cfg.mtu);

        let is_queue_empty = peer.queue_len() == 0;
        if !peer.send(pkt, now, &mut self.out) {
            self.tun.stats().add_tx_dropped(1);
        }

        // The queues must not consume the memory of the whole process.
        if is_queue_empty && peer.queue_len() > 0 {
            self.trim_queues(slot);
        }

        self.push(slot).await;
    }

    // trim_queues limits the number of the peers that can have queued packets.
    fn trim_queues(&mut self, slot: usize) {
        let max = (self.profile.packet_pool_size / self.profile.wg_queue_size).max(1);
        let mut n = 0;

        for (i, peer) in self.peers.iter_mut().enumerate() {
            let Some(peer) = peer else {
                continue;
            };

            if i != slot && peer.queue_len() > 0 {
                n += 1;
                if n >= max {
                    self.tun.stats().add_tx_dropped(peer.clear_queue() as u64);
                }
            }
        }
    }

    // handle_incoming only fails once the TUN device is closed.
    async fn handle_incoming(&mut self) -> io::Result<()> {
        let Some(mut buf) = self.recv_buf.take() else {
            return Ok(());
        };

        let now = clock::now();
        let mut ret = Ok(());

        for i in 1..=MAX_READS {
            for (src, data) in buf.iter() {
                self.handle_datagram(src, data, now).await;
                if self.received.len() >= MAX_WRITE_PACKETS {
                    ret = self.write_received().await;
                    if ret.is_err() {
                        break;
                    }
                }
            }

            if ret.is_err() || i == MAX_READS {
                break;
            }

            match self.sock.as_ref().map(|sock| sock.try_recv(&mut buf)) {
                Some(Ok(true)) => {}
                _ => break,
            }
        }

        self.flush().await;
        self.recv_buf = Some(buf);

        ret.and(self.write_received().await)
    }

    async fn write_received(&mut self) -> io::Result<()> {
        if self.received.is_empty() {
            return Ok(());
        }

        let ret = self.tun.write(&self.received).await;
        self.received.clear();

        ret
    }

    async fn handle_datagram(&mut self, src: SocketAddr, data: &[u8], now: Duration) {
        if data.is_empty() || data.len() > MAX_DATAGRAM_SIZE {
            return;
        }

        let is_data = data[0] != MSG_TYPE_HANDSHAKE_INIT && data[0] != MSG_TYPE_HANDSHAKE_RESPONSE;
        if !is_data {
            self.keys.rate_limiter.try_reset_count();
        }

        let mut pkt = self.pool.get();
        pkt[..data.len()].copy_from_slice(data);
        pkt.truncate(data.len());

        let kind = match self.keys.rate_limiter.verify_packet(src, pkt) {
            Ok(kind) => kind,
            Err(TunnResult::WriteToNetwork(reply)) => {
                self.push_to(src, &reply.into()).await;
                return;
            }
            Err(_) => return,
        };

        let slot = match &kind {
            WgKind::HandshakeInit(p) => {
                parse_handshake_anon(&self.keys.private_key, &self.keys.public_key, p)
                    .ok()
                    .and_then(|h| self.slots.get(&h.peer_static_public))
            }
            WgKind::HandshakeResp(p) => self.indices.get(&p.receiver_idx.get()),
            WgKind::CookieReply(p) => self.indices.get(&p.receiver_idx.get()),
            WgKind::Data(p) => self.indices.get(&p.header.receiver_idx.get()),
        };

        let Some((slot, peer)) = slot.and_then(|slot| Some((*slot, self.peers[*slot].as_mut()?)))
        else {
            return;
        };

        let pkt = peer.receive(kind, src, now, &mut self.out);
        self.is_status_stale |= !is_data;
        self.push(slot).await;

        let Some(pkt) = pkt else {
            return;
        };

        // Every Gateway can only send the packets of its own CIDRs.
        match IpPacket::parse(&pkt) {
            Some(ip) if self.routes.get(&ip.src) == Some(&slot) => {
                self.received.push((pkt, ip.len));
            }
            _ => self.tun.stats().add_rx_dropped(1),
        }
    }

    // push adds the outgoing packets of a peer to the current batch.
    async fn push(&mut self, slot: usize) {
        if self.out.is_empty() {
            return;
        }

        let mut out = std::mem::take(&mut self.out);
        let endpoint = self.peers[slot].as_ref().and_then(|p| p.endpoint);

        for pkt in out.drain(..) {
            if let MSG_TYPE_HANDSHAKE_INIT | MSG_TYPE_HANDSHAKE_RESPONSE = pkt[0] {
                self.add_index(u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]), slot);
            }

            match endpoint {
                Some(endpoint) => self.push_to(endpoint, &pkt).await,
                None => self.tun.stats().add_tx_dropped(1),
            }
        }

        self.out = out;
    }

    async fn push_to(&mut self, dst: SocketAddr, pkt: &Packet) {
        let Some(sock) = &self.sock else {
            return;
        };

        if self.batch.push(sock, dst, pkt) {
            return;
        }

        self.flush().await;

        if let Some(sock) = &self.sock {
            self.batch.push(sock, dst, pkt);
        }
    }

    fn add_index(&mut self, index: u32, slot: usize) {
        if self.indices.len() >= (self.slots.len() * 16).max(MIN_INDICES) {
            let index_table = &self.keys.index_table;
            self.indices.retain(|index, _| index_table.in_use(*index));
        }

        self.indices.insert(index, slot);
    }

    async fn flush(&mut self) {
        let Some(sock) = &self.sock else {
            self.batch.clear();
            return;
        };

        let (dst, segments, err) = match sock.flush(&mut self.batch).await {
            Ok(()) => {
                self.send_err = None;
                return;
            }
            Err(ret) => ret,
        };

        self.tun.stats().add_tx_dropped(segments as u64);

        if self.send_err != Some(err.kind()) {
            self.send_err = Some(err.kind());
            debug!("Could not send to the gw address: {dst}: {err}");
        }

        for peer in self.peers.iter_mut().flatten() {
            if peer.endpoint == Some(dst) {
                peer.on_send_failed();
            }
        }

        if is_dead_err(&err) && self.bind_at.is_none() {
            self.on_socket_dead(err);
        }
    }

    fn on_recv_err(&mut self, err: io::Error) {
        if !is_transient_recv_err(&err) {
            self.on_socket_dead(err);
        }
    }

    fn on_socket_dead(&mut self, err: io::Error) {
        warn!("The WireGuard UDP socket is no longer usable: {err}");

        self.sock = None;
        self.recv_buf = None;
        self.abort_resolver();
        self.schedule_rebind();
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.abort_resolver();
    }
}

// pad pads a packet to a multiple of 16 bytes without exceeding the MTU.
fn pad(pkt: &mut Packet, mtu: usize) {
    let len = pkt.len().next_multiple_of(PADDING).min(mtu).max(pkt.len());
    pkt.buf_mut().resize(len, 0);
}

fn get_keys(private_key: &[u8; 32]) -> Keys {
    let private_key = StaticSecret::from(*private_key);
    let public_key = PublicKey::from(&private_key);

    Keys {
        rate_limiter: Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT)),
        index_table: IndexTable::from_os_rng(),
        private_key,
        public_key,
    }
}

#[cfg(target_os = "linux")]
fn get_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*private_key)).to_bytes()
}

fn get_wg_config(cfg: &Config) -> Result<WgConfig> {
    let private_key = cfg
        .private_key
        .clone()
        .ok_or_else(|| Error::invalid_argument("The WireGuard private key is not set"))?;

    let mut peers: Vec<PeerConfig> = Vec::new();

    for gw in &cfg.gateways {
        let Some(wg) = &gw.wireguard else {
            debug!("Skipping Gateway without WireGuard info: {}", gw.id);
            continue;
        };

        let endpoints = gw.get_wireguard_endpoints();
        if endpoints.is_empty() {
            warn!("Skipping Gateway without any usable address: {}", gw.id);
            continue;
        }

        if peers.iter().any(|p| p.public_key == wg.public_key) {
            warn!("Skipping Gateway with a duplicate public key: {}", gw.id);
            continue;
        }

        let preshared_key = match &cfg.preshared_key_root {
            Some(root) if wg.use_preshared_key => Some(psk::get_preshared_key(root, &gw.id)?),
            _ => None,
        };

        peers.push(PeerConfig {
            id: gw.id.clone(),
            public_key: wg.public_key,
            preshared_key,
            endpoints,
            cidrs: cfg.get_gateway_cidrs(gw),
            keepalive: cfg
                .get_keepalive_seconds(wg)
                .map(|s| Duration::from_secs(s as u64)),
        });
    }

    Ok(WgConfig {
        revision: cfg.revision,
        private_key,
        peers,
        mtu: cfg.get_mtu() as usize,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Gateway;
    use crate::config::tests::get_config;

    #[test]
    fn test_get_wg_config() {
        let mut cfg = get_config();
        let gw = cfg.gateways[0].clone();
        let get_gateway = |id: &str, key: u8| -> Gateway {
            let mut ret = gw.clone();
            ret.id = id.to_string();
            ret.wireguard.as_mut().unwrap().public_key = [key; 32];
            ret
        };

        cfg.gateways = vec![
            get_gateway("a7k2m9qx", 1),
            get_gateway("gw-2", 2),
            get_gateway("gw-3", 1),
            get_gateway("gw-4", 4),
        ];
        cfg.gateways[1].addresses = vec!["0.0.0.0".parse().unwrap()];
        cfg.gateways[3].wireguard = None;

        let ret = get_wg_config(&cfg).unwrap();
        assert_eq!(ret.peers.len(), 1);
        assert_eq!(ret.peers[0].id, "a7k2m9qx");
        assert!(ret.peers[0].preshared_key.is_none());

        // The preshared key requires both the root key and the Gateway.
        cfg.preshared_key_root = Some(Zeroizing::new([1; 32]));
        assert!(
            get_wg_config(&cfg).unwrap().peers[0]
                .preshared_key
                .is_none()
        );

        if let Some(wg) = &mut cfg.gateways[0].wireguard {
            wg.use_preshared_key = true;
        }
        assert_eq!(
            get_wg_config(&cfg).unwrap().peers[0].preshared_key,
            Some(psk::get_preshared_key(&[1; 32], "a7k2m9qx").unwrap())
        );

        cfg.preshared_key_root = None;
        assert!(
            get_wg_config(&cfg).unwrap().peers[0]
                .preshared_key
                .is_none()
        );

        cfg.private_key = None;
        assert!(get_wg_config(&cfg).is_err());
    }

    #[test]
    fn test_pad() {
        for (len, mtu, ret) in [
            (0, 1280, 0),
            (1, 1280, 16),
            (16, 1280, 16),
            (17, 1280, 32),
            (1279, 1280, 1280),
            (1300, 1300, 1300),
            (1310, 1300, 1310),
        ] {
            let mut pkt = Packet::from_bytes(bytes::BytesMut::from(&vec![1; len][..]));
            pad(&mut pkt, mtu);
            assert_eq!(pkt.len(), ret, "{len}");
            assert!(pkt[len..].iter().all(|b| *b == 0));
        }
    }
}
