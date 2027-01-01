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

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use super::WgConfig;
use super::device::{Device, DeviceState, PeerState, PeerUpdate};
use super::peer::{
    FAILING_TIMEOUT, HANDSHAKE_TIMEOUT, HANDSHAKES_PER_ENDPOINT, NEW_HANDSHAKE_TIMEOUT, PeerConfig,
    REJECT_AFTER_TIME, REKEY_AFTER_TIME,
};
use crate::clock;
use crate::config::get_masked;
use crate::errors::Error;
use crate::host::Host;
use crate::network::{NetworkState, get_backoff};
use crate::platform::KernelHandle;
use crate::resolve::{Endpoints, Resolver};
use crate::transport::{TransportCtx, TransportStatus, get_no_gateway_err};

const POLL_INTERVAL_MIN: Duration = Duration::from_millis(50);
const POLL_INTERVAL_MAX: Duration = Duration::from_secs(1);
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(5);

const ENDPOINT_TIMEOUT: Duration = HANDSHAKE_TIMEOUT.saturating_mul(HANDSHAKES_PER_ENDPOINT);

const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(120);
const FAST_RETRIES_PER_ENDPOINT: u32 = 2;

const REKEY_MARGIN: Duration = Duration::from_secs(5);

const KEEPALIVE_PACKET_LEN: u64 = 32;

pub struct Runner {
    host: Arc<Host>,
    handle: KernelHandle,
    cfg_rx: watch::Receiver<Arc<WgConfig>>,
    network_rx: watch::Receiver<NetworkState>,
    status_tx: watch::Sender<TransportStatus>,

    cfg: Arc<WgConfig>,
    network: NetworkState,
    dev: Option<Device>,
    private_key: Option<Zeroizing<[u8; 32]>>,
    public_key: [u8; 32],
    peers: Vec<Peer>,
    removed: HashSet<[u8; 32]>,
    is_suspended: bool,
    revision: u64,
    err: Option<Error>,

    verified_at: Duration,
    polled_at: Duration,
    poll_at: Duration,
    poll_interval: Duration,
}

struct Peer {
    cfg: PeerConfig,
    applied: Option<PeerState>,
    endpoints: Endpoints,
    endpoint: Option<SocketAddr>,
    session_at: Option<Duration>,
    has_connected: bool,
    failing_at: Option<Duration>,
    retry_at: Option<Duration>,
    retries: u32,
}

impl Runner {
    pub fn new(
        ctx: TransportCtx,
        handle: KernelHandle,
        mut cfg_rx: watch::Receiver<Arc<WgConfig>>,
    ) -> Runner {
        let TransportCtx {
            host,
            mut network_rx,
            status_tx,
            ..
        } = ctx;

        let cfg = cfg_rx.borrow_and_update().clone();
        let network = network_rx.borrow_and_update().clone();

        Runner {
            host,
            handle,
            cfg_rx,
            network_rx,
            status_tx,
            cfg,
            network,
            dev: None,
            private_key: None,
            public_key: [0; 32],
            peers: Vec::new(),
            removed: HashSet::new(),
            is_suspended: false,
            revision: 0,
            err: None,
            verified_at: Duration::ZERO,
            polled_at: Duration::ZERO,
            poll_at: Duration::ZERO,
            poll_interval: POLL_INTERVAL_MIN,
        }
    }

    pub async fn run(mut self, cancel: CancellationToken) {
        self.set_config(self.cfg.clone()).await;

        loop {
            self.update_status();

            let delay = self.poll_at.saturating_sub(clock::now());

            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = self.cfg_rx.changed() => {
                    if res.is_err() {
                        break;
                    }

                    let cfg = self.cfg_rx.borrow_and_update().clone();
                    self.set_config(cfg).await;
                }
                res = self.network_rx.changed() => {
                    if res.is_err() {
                        break;
                    }

                    let network = self.network_rx.borrow_and_update().clone();
                    self.set_network(network).await;
                }
                _ = tokio::time::sleep(delay), if self.network.is_available || !self.is_suspended => {
                    if self.network.is_available {
                        self.poll();
                    } else {
                        self.suspend();
                    }
                }
            }
        }

        if let Some(dev) = &mut self.dev
            && let Err(err) = tokio::task::block_in_place(|| dev.clear())
        {
            debug!("Could not clear the WireGuard interface: {err}");
        }
    }

    async fn set_config(&mut self, cfg: Arc<WgConfig>) {
        let now = clock::now();

        if self.private_key.is_none() || *cfg.private_key != *self.cfg.private_key {
            self.private_key = None;
            self.public_key = super::get_public_key(&cfg.private_key);
            self.peers.clear();
        }
        self.cfg = cfg.clone();

        let mut prev = std::mem::take(&mut self.peers);
        let mut resolver = Resolver::new(&self.host);
        let mut moved = Vec::new();

        for peer_cfg in get_peers(&cfg) {
            let mut peer = match prev
                .iter()
                .position(|p| p.cfg.public_key == peer_cfg.public_key)
            {
                Some(idx) => prev.swap_remove(idx),
                None => Peer::new(peer_cfg.clone()),
            };

            self.removed.remove(&peer_cfg.public_key);

            if peer.endpoint.is_none() || peer.cfg.endpoints != peer_cfg.endpoints {
                let endpoint = peer.endpoint;
                peer.set_endpoints(resolver.get_endpoints(&peer_cfg.endpoints).await);

                if peer.applied.is_some() && peer.endpoint != endpoint {
                    debug!("The address of the gw has changed: {}", peer_cfg.id);
                    if peer.is_active(now) {
                        moved.push(self.peers.len());
                    }
                    peer.applied = None;
                    self.removed.insert(peer_cfg.public_key);
                }
            }

            peer.cfg = peer_cfg;
            if peer.applied.is_none() {
                peer.reset(now);
            }
            self.peers.push(peer);
        }

        self.removed.extend(prev.iter().map(|p| p.cfg.public_key));

        if !self.network.is_available {
            self.suspend();
            return;
        }

        self.apply();
        for idx in moved {
            if self.peers[idx].cfg.keepalive.is_none() {
                self.peers[idx].start(now);
                self.trigger(idx);
            }
        }
        self.schedule_poll();
    }

    async fn set_network(&mut self, network: NetworkState) {
        let is_changed = network.generation != self.network.generation;
        self.network = network;

        if !self.network.is_available {
            self.suspend();
            return;
        }

        let now = clock::now();
        let is_resumed = self.private_key.is_none();
        if !is_changed && !is_resumed && now.saturating_sub(self.verified_at) < HANDSHAKE_TIMEOUT {
            return;
        }
        self.verified_at = now;

        debug!("Verifying the WireGuard gws");

        let mut resolver = Resolver::new(&self.host);
        for peer in &mut self.peers {
            peer.set_endpoints(resolver.get_endpoints(&peer.cfg.endpoints).await);
        }

        self.apply();

        if !is_resumed && self.peers.iter().any(|p| p.is_active(now)) {
            let key = self.cfg.private_key.clone();
            let _ = self.call(|dev| dev.expire_sessions(&key));

            for idx in 0..self.peers.len() {
                if self.peers[idx].is_active(now) {
                    self.peers[idx].start(now);
                    self.trigger(idx);
                }
            }
        }

        self.schedule_poll();
    }

    fn suspend(&mut self) {
        debug!("Suspending the WireGuard engine");

        self.private_key = None;
        self.removed.clear();
        for peer in &mut self.peers {
            peer.clear();
        }

        self.is_suspended = self.is_suspended || self.call(|dev| dev.clear()).is_ok();
        if self.is_suspended {
            self.revision = self.cfg.revision;
            self.err = None;
        } else {
            self.poll_at = clock::now() + POLL_INTERVAL_MAX;
        }
    }

    fn schedule_poll(&mut self) {
        self.poll_interval = POLL_INTERVAL_MIN;
        self.poll_at = clock::now() + POLL_INTERVAL_MIN;
    }

    fn call<T>(&mut self, f: impl FnOnce(&mut Device) -> io::Result<T>) -> io::Result<T> {
        let ret = tokio::task::block_in_place(|| {
            if self.dev.is_none() {
                self.dev = Some(Device::open(self.handle.index())?);
            }

            match &mut self.dev {
                Some(dev) => f(dev),
                None => Err(io::ErrorKind::NotConnected.into()),
            }
        });

        ret.inspect_err(|err| {
            if err.raw_os_error() == Some(libc::ENODEV) {
                self.handle.set_removed();
            }

            let err = Error::platform(format!(
                "Could not configure the WireGuard interface: {err}"
            ));
            if self.err.as_ref() != Some(&err) {
                warn!("{err}");
                self.err = Some(err);
            }
            self.dev = None;
        })
    }

    fn apply(&mut self) {
        if self.do_apply().is_ok() {
            self.revision = self.cfg.revision;
            self.err = None;
        }
    }

    fn do_apply(&mut self) -> io::Result<()> {
        let mut ret = Ok(());

        if self.private_key.is_none() {
            debug!("Setting the WireGuard private key");
            self.is_suspended = false;
            let key = self.cfg.private_key.clone();
            self.call(|dev| {
                dev.clear()?;
                dev.set_private_key(&key)
            })?;
            self.private_key = Some(key);

            self.removed.clear();
            for peer in &mut self.peers {
                peer.reset(clock::now());
            }
        }

        for key in self.removed.clone() {
            debug!("Removing a WireGuard gw");
            match self.call(|dev| dev.remove_peer(&key)) {
                Ok(()) => {
                    self.removed.remove(&key);
                }
                Err(err) => ret = ret.and(ignore_peer_err(err)?),
            }
        }

        for idx in 0..self.peers.len() {
            let peer = &mut self.peers[idx];
            let Some(update) = peer.get_update() else {
                continue;
            };

            let action = if update.is_new { "Adding" } else { "Updating" };
            debug!("{action} the WireGuard gw: {}", peer.cfg.id);

            let key = peer.cfg.public_key;
            let applied = peer.applied.take().unwrap_or_default();
            match self.call(|dev| dev.set_peer(&key, &update)) {
                Ok(()) => self.peers[idx].set_applied(applied),
                Err(err) => ret = ret.and(ignore_peer_err(err)?),
            }
        }

        ret
    }

    fn trigger(&mut self, idx: usize) {
        let peer = &self.peers[idx];
        let key = peer.cfg.public_key;

        let steps = match peer.cfg.get_keepalive_seconds() {
            0 => [1, 0],
            keepalive => [0, keepalive],
        };

        for keepalive in steps {
            let _ = self.call(|dev| {
                dev.set_peer(
                    &key,
                    &PeerUpdate {
                        keepalive_seconds: Some(keepalive),
                        ..Default::default()
                    },
                )
            });
        }
    }

    fn poll(&mut self) {
        let Ok(state) = self.call(|dev| dev.get_state()) else {
            self.poll_at = clock::now() + POLL_INTERVAL_MAX;
            return;
        };

        let now = clock::now();
        let elapsed = now.saturating_sub(self.polled_at);
        self.polled_at = now;

        self.update(state, now, elapsed);
        self.apply();

        let is_healthy = self.is_healthy(now);
        let mut retried = Vec::new();
        for (idx, peer) in self.peers.iter_mut().enumerate() {
            if peer.retry_at.is_none_or(|t| t > now) {
                continue;
            }

            peer.retry(now);
            if peer.cfg.keepalive.is_some() || !is_healthy {
                retried.push(idx);
            }
        }

        if !retried.is_empty() {
            self.apply();
        }
        for idx in retried {
            self.trigger(idx);
        }

        self.poll_at = now + self.get_poll_interval(now);
    }

    fn update(&mut self, mut state: DeviceState, now: Duration, elapsed: Duration) {
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        if state.public_key != Some(self.public_key) {
            debug!("The WireGuard private key has been modified");
            self.private_key = None;
        }

        for peer in &mut self.peers {
            match state.peers.remove(&peer.cfg.public_key) {
                Some(state) => peer.update(state, now, wall_now, elapsed),
                None if peer.applied.is_some() => {
                    debug!("The WireGuard gw has been removed: {}", peer.cfg.id);
                    peer.reset(now);
                }
                None => {}
            }
        }

        for key in state.peers.into_keys() {
            if self.removed.insert(key) {
                debug!("Found an unknown WireGuard gw");
            }
        }
    }

    fn get_poll_interval(&mut self, now: Duration) -> Duration {
        let is_waiting = self
            .peers
            .iter()
            .any(|p| p.failing_at.is_some() && !p.is_failing(now));

        if !is_waiting && (self.is_reachable(now) || self.peers.iter().all(|p| p.is_backing_off()))
        {
            self.poll_interval = POLL_INTERVAL_MAX;
            return IDLE_POLL_INTERVAL;
        }

        let ret = self.poll_interval;
        self.poll_interval = (ret * 2).min(POLL_INTERVAL_MAX);

        ret
    }

    fn is_healthy(&self, now: Duration) -> bool {
        self.peers.iter().any(|p| p.is_healthy(now))
    }

    fn is_reachable(&self, now: Duration) -> bool {
        self.peers
            .iter()
            .any(|p| p.is_healthy(now) || (p.cfg.keepalive.is_none() && !p.is_failing(now)))
    }

    fn update_status(&mut self) {
        let now = clock::now();

        let err = if self.peers.is_empty() {
            Some(get_no_gateway_err())
        } else if let Some(err) = &self.err {
            Some(err.clone())
        } else if !self.is_healthy(now) && self.peers.iter().any(|p| p.is_failing(now)) {
            Some(Error::transport("Could not reach any Gateway"))
        } else {
            None
        };

        let ret = TransportStatus {
            revision: self.revision,
            gateways: self.peers.len() as u32,
            connected_gateways: self.peers.iter().filter(|p| p.is_connected(now)).count() as u32,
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
}

impl PeerConfig {
    fn get_keepalive_seconds(&self) -> u16 {
        self.keepalive.map_or(0, |k| k.as_secs() as u16)
    }
}

impl Peer {
    fn new(cfg: PeerConfig) -> Peer {
        Peer {
            cfg,
            applied: None,
            endpoints: Endpoints::default(),
            endpoint: None,
            session_at: None,
            has_connected: false,
            failing_at: None,
            retry_at: None,
            retries: 0,
        }
    }

    fn clear(&mut self) {
        self.applied = None;
        self.session_at = None;
        self.has_connected = false;
        self.failing_at = None;
        self.retry_at = None;
        self.retries = 0;
    }

    fn reset(&mut self, now: Duration) {
        self.clear();

        if self.cfg.keepalive.is_some() {
            self.start(now);
        }
    }

    fn set_applied(&mut self, prev: PeerState) {
        self.applied = Some(PeerState {
            preshared_key: self.cfg.preshared_key.clone().unwrap_or_default(),
            endpoint: self.endpoint,
            keepalive_seconds: self.cfg.get_keepalive_seconds(),
            cidrs: self.cfg.cidrs.iter().copied().collect(),
            ..prev
        });
    }

    fn get_update(&self) -> Option<PeerUpdate> {
        let preshared_key = self.cfg.preshared_key.clone().unwrap_or_default();
        let keepalive_seconds = self.cfg.get_keepalive_seconds();

        let Some(cur) = &self.applied else {
            return Some(PeerUpdate {
                is_new: true,
                preshared_key: Some(preshared_key),
                endpoint: self.endpoint,
                keepalive_seconds: Some(keepalive_seconds),
                cidrs: Some(self.cfg.cidrs.clone()),
            });
        };

        let has_cidrs = cur.cidrs.len() == self.cfg.cidrs.len()
            && self.cfg.cidrs.iter().all(|c| cur.cidrs.contains(c));

        let ret = PeerUpdate {
            is_new: false,
            preshared_key: (cur.preshared_key != preshared_key).then_some(preshared_key),
            endpoint: self.endpoint.filter(|_| cur.endpoint != self.endpoint),
            keepalive_seconds: (cur.keepalive_seconds != keepalive_seconds)
                .then_some(keepalive_seconds),
            cidrs: (!has_cidrs).then(|| self.cfg.cidrs.clone()),
        };

        let is_changed = ret.preshared_key.is_some()
            || ret.endpoint.is_some()
            || ret.keepalive_seconds.is_some()
            || ret.cidrs.is_some();

        is_changed.then_some(ret)
    }

    fn set_endpoints(&mut self, endpoints: Endpoints) {
        if self
            .endpoint
            .is_none_or(|cur| !endpoints.get_routable().contains(&cur))
        {
            self.endpoint = endpoints.addrs.first().copied();
        }

        self.endpoints = endpoints;
    }

    fn start(&mut self, now: Duration) {
        self.failing_at.get_or_insert(now + FAILING_TIMEOUT);
        self.retry_at = Some(now + ENDPOINT_TIMEOUT);
        self.retries = 0;
    }

    fn get_fast_retries(&self) -> u32 {
        (self.endpoints.addrs.len().max(1) as u32).saturating_mul(FAST_RETRIES_PER_ENDPOINT)
    }

    fn is_backing_off(&self) -> bool {
        self.retries > self.get_fast_retries()
    }

    fn get_retry_delay(&self) -> Duration {
        if !self.is_backing_off() {
            return ENDPOINT_TIMEOUT;
        }

        get_backoff(
            self.retries - self.get_fast_retries() + 1,
            ENDPOINT_TIMEOUT,
            RETRY_BACKOFF_MAX,
        )
    }

    fn retry(&mut self, now: Duration) {
        self.retries += 1;
        self.retry_at = Some(now + self.get_retry_delay());

        let addrs = &self.endpoints.addrs;
        let idx = addrs
            .iter()
            .position(|addr| Some(*addr) == self.endpoint)
            .map_or(0, |idx| (idx + 1) % addrs.len());

        if let Some(addr) = addrs.get(idx)
            && self.endpoint != Some(*addr)
        {
            debug!("Trying another address of the gw: {}: {addr}", self.cfg.id);
            self.endpoint = Some(*addr);
        }
    }

    fn update(&mut self, state: PeerState, now: Duration, wall_now: Duration, elapsed: Duration) {
        let Some(prev) = self.applied.take() else {
            return;
        };
        let handshake = state.handshake;

        if state.endpoint.is_some() && prev.endpoint != state.endpoint {
            debug!("The gw: {} is now at: {:?}", self.cfg.id, state.endpoint);
            self.endpoint = state.endpoint;
        }

        let is_received = state.rx_bytes > prev.rx_bytes;
        let is_sent = state.tx_bytes
            > prev
                .tx_bytes
                .saturating_add(self.get_keepalive_len(elapsed));

        self.applied = Some(state);

        if let Some(handshake) = handshake
            && prev.handshake != Some(handshake)
        {
            debug!(
                "Completed the WireGuard handshake of the gw: {}",
                self.cfg.id
            );
            let age = wall_now.saturating_sub(handshake).min(elapsed);
            self.session_at = Some(now.saturating_sub(age));
            self.has_connected = true;
        } else if !is_received {
            if self.failing_at.is_none() && self.is_overdue(now) {
                self.start(now);
            } else if self.failing_at.is_none() && is_sent {
                let timeout = if self.is_connected(now) {
                    NEW_HANDSHAKE_TIMEOUT
                } else {
                    Duration::ZERO
                };
                self.start(now + timeout);
            }
            return;
        }

        self.failing_at = None;
        self.retry_at = None;
        self.retries = 0;
    }

    fn get_keepalive_len(&self, elapsed: Duration) -> u64 {
        let n = match self.cfg.get_keepalive_seconds() {
            0 => 1,
            keepalive => elapsed.as_secs() / u64::from(keepalive) + 1,
        };

        KEEPALIVE_PACKET_LEN * n
    }

    fn is_overdue(&self, now: Duration) -> bool {
        let Some(keepalive) = self.cfg.keepalive else {
            return false;
        };

        let timeout = REJECT_AFTER_TIME.max(REKEY_AFTER_TIME + keepalive + REKEY_MARGIN);

        self.session_at
            .is_none_or(|t| now.saturating_sub(t) >= timeout)
    }

    fn is_connected(&self, now: Duration) -> bool {
        self.session_at
            .is_some_and(|t| now.saturating_sub(t) < REJECT_AFTER_TIME)
    }

    fn is_failing(&self, now: Duration) -> bool {
        self.failing_at.is_some_and(|t| t <= now)
    }

    fn is_healthy(&self, now: Duration) -> bool {
        self.has_connected && !self.is_failing(now)
    }

    fn is_active(&self, now: Duration) -> bool {
        self.cfg.keepalive.is_some() || self.is_connected(now) || self.failing_at.is_some()
    }
}

fn ignore_peer_err(err: io::Error) -> io::Result<io::Result<()>> {
    match err.raw_os_error() {
        Some(libc::EINVAL | libc::ENOMEM | libc::EAFNOSUPPORT | libc::EMSGSIZE) => Ok(Err(err)),
        _ => Err(err),
    }
}

fn get_peers(cfg: &WgConfig) -> Vec<PeerConfig> {
    let mut used = HashSet::new();
    let mut ret = cfg.peers.clone();

    for peer in &mut ret {
        let id = &peer.id;
        peer.cidrs.retain_mut(|cidr| {
            *cidr = get_masked(cidr);
            let is_unused = used.insert(*cidr);
            if !is_unused {
                warn!("The CIDR: {cidr} of the gw: {id} already belongs to another one");
            }
            is_unused
        });
    }

    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEEPALIVE: Duration = Duration::from_secs(30);

    fn get_peer_config(keepalive: Option<Duration>) -> PeerConfig {
        PeerConfig {
            id: "gw-1".to_string(),
            public_key: [1; 32],
            preshared_key: None,
            endpoints: vec!["1.2.3.4:1".parse().unwrap(), "1.2.3.5:1".parse().unwrap()],
            cidrs: vec!["10.1.0.0/16".parse().unwrap()],
            keepalive,
        }
    }

    struct TestPeer {
        peer: Peer,
        state: PeerState,
        now: Duration,
        polled_at: Duration,
    }

    impl TestPeer {
        fn new(keepalive: Option<Duration>) -> TestPeer {
            let cfg = get_peer_config(keepalive);
            let mut peer = Peer::new(cfg.clone());
            peer.set_endpoints(Endpoints::new(cfg.endpoints.clone(), 2));
            peer.set_applied(PeerState::default());

            TestPeer {
                state: peer.applied.clone().unwrap(),
                peer,
                now: Duration::from_secs(1000),
                polled_at: Duration::from_secs(1000),
            }
        }

        fn poll(&mut self, secs: u64, f: impl FnOnce(&mut PeerState, Duration)) {
            self.now += Duration::from_secs(secs);
            let (now, wall_now) = (self.now, self.now + Duration::from_secs(1_000_000));
            f(&mut self.state, wall_now);
            self.peer
                .update(self.state.clone(), now, wall_now, now - self.polled_at);
            self.polled_at = now;
        }

        fn connect(&mut self) {
            self.peer.start(self.now);
            self.poll(1, |s, wall_now| {
                s.handshake = Some(wall_now);
                s.rx_bytes += 92;
                s.tx_bytes += 148;
            });
            assert!(self.peer.is_connected(self.now));
            assert!(self.peer.is_healthy(self.now));
            assert!(self.peer.failing_at.is_none());
        }
    }

    #[test]
    fn test_peer_connect() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        t.peer.start(t.now);
        assert!(!t.peer.is_failing(t.now));
        assert!(!t.peer.is_healthy(t.now));

        t.poll(14, |s, _| s.tx_bytes += 148);
        assert!(!t.peer.is_failing(t.now));
        t.poll(1, |_, _| {});
        assert!(t.peer.is_failing(t.now));
        assert!(!t.peer.is_connected(t.now));

        t.connect();

        t.poll(170, |s, _| {
            s.rx_bytes += 32;
            s.tx_bytes += 32;
        });
        assert!(t.peer.is_connected(t.now));
        t.poll(10, |s, _| s.rx_bytes += 32);
        assert!(!t.peer.is_connected(t.now));
        assert!(t.peer.is_healthy(t.now));
    }

    #[test]
    fn test_peer_session_age() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        t.poll(100, |s, wall_now| {
            s.handshake = Some(wall_now - Duration::from_secs(60));
        });
        assert_eq!(t.peer.session_at, Some(t.now - Duration::from_secs(60)));

        t.poll(5, |s, wall_now| {
            s.handshake = Some(wall_now - Duration::from_secs(3600));
        });
        assert_eq!(t.peer.session_at, Some(t.now - Duration::from_secs(5)));

        t.poll(5, |s, wall_now| {
            s.handshake = Some(wall_now + Duration::from_secs(3600));
        });
        assert_eq!(t.peer.session_at, Some(t.now));
    }

    #[test]
    fn test_peer_unanswered_data() {
        for keepalive in [None, Some(KEEPALIVE)] {
            let mut t = TestPeer::new(keepalive);
            t.connect();

            t.poll(5, |s, _| s.tx_bytes += KEEPALIVE_PACKET_LEN);
            assert!(t.peer.failing_at.is_none());
            t.poll(60, |s, _| {
                s.tx_bytes += keepalive.map_or(1, |_| 3) * KEEPALIVE_PACKET_LEN;
            });
            assert!(t.peer.failing_at.is_none());

            t.poll(5, |s, _| {
                s.tx_bytes += 1000;
                s.rx_bytes += 1000;
            });
            assert!(t.peer.failing_at.is_none());

            t.poll(5, |s, _| s.tx_bytes += 1000);
            assert_eq!(
                t.peer.failing_at,
                Some(t.now + NEW_HANDSHAKE_TIMEOUT + FAILING_TIMEOUT)
            );
            t.poll(5, |s, _| s.rx_bytes += 32);
            assert!(t.peer.failing_at.is_none());

            t.poll(5, |s, _| s.tx_bytes += 1000);
            t.poll(30, |s, _| s.tx_bytes += 1000);
            assert!(t.peer.is_healthy(t.now));
            t.poll(1, |s, _| s.tx_bytes += 1000);
            assert!(t.peer.is_connected(t.now));
            assert!(!t.peer.is_healthy(t.now));
        }
    }

    #[test]
    fn test_peer_overdue() {
        for (keepalive, timeout) in [(30, 180), (120, 245)] {
            let mut t = TestPeer::new(Some(Duration::from_secs(keepalive)));
            t.connect();

            t.poll(timeout - 1, |_, _| {});
            assert!(t.peer.failing_at.is_none());
            t.poll(1, |_, _| {});
            assert!(t.peer.failing_at.is_some());
        }

        let mut t = TestPeer::new(None);
        t.connect();
        t.poll(3600, |_, _| {});
        assert!(t.peer.failing_at.is_none());
        assert!(!t.peer.is_connected(t.now));
        assert!(t.peer.is_healthy(t.now));
        assert!(!t.peer.is_active(t.now));

        t.poll(5, |s, _| s.tx_bytes += 148);
        assert_eq!(t.peer.failing_at, Some(t.now + FAILING_TIMEOUT));
        assert!(t.peer.is_active(t.now));
    }

    #[test]
    fn test_peer_endpoints() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        let addrs = t.peer.cfg.endpoints.clone();
        assert!(t.peer.get_update().is_none());

        t.peer.start(t.now);
        for idx in [1, 0, 1] {
            t.peer.retry(t.now);
            assert_eq!(t.peer.endpoint, Some(addrs[idx]));
            assert_eq!(t.peer.retry_at, Some(t.now + ENDPOINT_TIMEOUT));
        }
        let update = t.peer.get_update().unwrap();
        assert!(!update.is_new);
        assert_eq!(update.endpoint, Some(addrs[1]));
        assert!(update.cidrs.is_none());

        let addr = "1.2.3.6:2".parse().unwrap();
        t.poll(1, |s, _| s.endpoint = Some(addr));
        assert_eq!(t.peer.endpoint, Some(addr));
        assert!(t.peer.get_update().is_none());

        t.peer.set_endpoints(Endpoints::new(addrs.clone(), 1));
        assert_eq!(t.peer.endpoint, Some(addrs[0]));
        t.peer.retry(t.now);
        t.peer.set_endpoints(Endpoints::new(addrs.clone(), 1));
        assert_eq!(t.peer.endpoint, Some(addrs[0]));
    }

    #[test]
    fn test_peer_retry_backoff() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        t.peer.start(t.now);

        let mut get_delay = || {
            t.peer.retry(t.now);
            (t.peer.retry_at.unwrap() - t.now, t.peer.is_backing_off())
        };
        for _ in 0..4 {
            assert_eq!(get_delay(), (ENDPOINT_TIMEOUT, false));
        }
        for secs in [21, 43, 86, 120, 120] {
            let (delay, is_backing_off) = get_delay();
            assert!(is_backing_off);
            assert!(delay >= Duration::from_secs(secs), "{delay:?}");
            assert!(delay < Duration::from_secs(secs + 2) * 3 / 2, "{delay:?}");
        }

        t.peer.start(t.now);
        assert!(!t.peer.is_backing_off());
        for _ in 0..8 {
            t.peer.retry(t.now);
        }
        t.connect();
        assert!(!t.peer.is_backing_off());
    }

    #[test]
    fn test_peer_reset() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        t.connect();

        t.peer.start(t.now);
        t.poll(15, |_, _| {});
        assert!(!t.peer.is_healthy(t.now));
        t.peer.start(t.now);
        assert!(!t.peer.is_healthy(t.now));
        t.connect();

        t.peer.reset(t.now);
        assert!(!t.peer.is_connected(t.now));
        assert!(!t.peer.is_healthy(t.now));
        assert!(t.peer.is_active(t.now));
        assert!(t.peer.get_update().unwrap().is_new);

        t.peer.clear();
        assert!(t.peer.failing_at.is_none());

        t.poll(1, |s, wall_now| s.handshake = Some(wall_now));
        assert!(!t.peer.is_healthy(t.now));
    }

    #[test]
    fn test_peer_drift() {
        let mut t = TestPeer::new(Some(KEEPALIVE));
        t.poll(1, |_, _| {});
        assert!(t.peer.get_update().is_none());

        t.poll(1, |s, _| {
            s.cidrs = ["10.1.0.0/16", "10.2.0.0/16"]
                .map(|s| s.parse().unwrap())
                .into();
        });
        let update = t.peer.get_update().unwrap();
        assert_eq!(update.cidrs, Some(t.peer.cfg.cidrs.clone()));
        assert!(update.keepalive_seconds.is_none() && update.preshared_key.is_none());

        t.poll(1, |s, _| {
            s.cidrs = ["10.2.0.0/16".parse().unwrap()].into();
            s.keepalive_seconds = 0;
            s.preshared_key = Zeroizing::new([3; 32]);
        });
        let update = t.peer.get_update().unwrap();
        assert_eq!(update.cidrs, Some(t.peer.cfg.cidrs.clone()));
        assert_eq!(update.keepalive_seconds, Some(30));
        assert_eq!(update.preshared_key, Some(Zeroizing::new([0; 32])));
        assert!(update.endpoint.is_none());

        let prev = t.peer.applied.take().unwrap();
        t.peer.set_applied(prev);
        assert!(t.peer.get_update().is_none());
    }

    #[test]
    fn test_peer_get_update() {
        let mut t = TestPeer::new(Some(KEEPALIVE));

        t.peer.cfg.keepalive = None;
        let update = t.peer.get_update().unwrap();
        assert_eq!(update.keepalive_seconds, Some(0));
        assert!(update.preshared_key.is_none() && update.cidrs.is_none());

        t.peer.cfg.keepalive = Some(KEEPALIVE);
        t.peer.cfg.cidrs.clear();
        let update = t.peer.get_update().unwrap();
        assert_eq!(update.cidrs, Some(Vec::new()));
        assert!(update.keepalive_seconds.is_none());

        t.peer.applied = None;
        t.peer.cfg.preshared_key = Some(Zeroizing::new([2; 32]));
        let update = t.peer.get_update().unwrap();
        assert!(update.is_new);
        assert_eq!(update.keepalive_seconds, Some(30));
        assert_eq!(update.endpoint, t.peer.endpoint);

        t.peer.set_applied(PeerState::default());
        assert!(t.peer.get_update().is_none());
        t.peer.cfg.preshared_key = None;
        let update = t.peer.get_update().unwrap();
        assert_eq!(update.preshared_key, Some(Zeroizing::new([0; 32])));
    }

    #[test]
    fn test_get_peers() {
        let get_peer = |key: u8, cidrs: &[&str]| PeerConfig {
            public_key: [key; 32],
            cidrs: cidrs.iter().map(|s| s.parse().unwrap()).collect(),
            ..get_peer_config(None)
        };

        let ret = get_peers(&WgConfig {
            revision: 1,
            private_key: Zeroizing::new([1; 32]),
            peers: vec![
                get_peer(1, &["10.1.2.3/16", "10.1.0.0/16", "fdee::/64"]),
                get_peer(2, &["10.1.0.0/16", "10.1.0.0/24"]),
            ],
            mtu: 1280,
        });
        assert_eq!(
            ret[0].cidrs,
            ["10.1.0.0/16", "fdee::/64"].map(|s| s.parse().unwrap())
        );
        assert_eq!(ret[1].cidrs, ["10.1.0.0/24".parse().unwrap()]);
    }
}
