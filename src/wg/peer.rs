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

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{PresharedKey, Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use ipnetwork::IpNetwork;
use tracing::debug;
use zeroize::Zeroizing;

use crate::network::get_backoff;
use crate::resolve::Endpoints;

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REKEY_AFTER_TIME_RECV: Duration = Duration::from_secs(165);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const ZEROIZE_AFTER_TIME: Duration = Duration::from_secs(540);

// The following timeouts are slightly longer than those of the WireGuard
// state machine so that its timers are always due once they elapse.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(5400);
pub const NEW_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(15400);
const PASSIVE_KEEPALIVE_TIMEOUT: Duration = Duration::from_millis(10050);
const SESSION_TIMEOUT_MARGIN: Duration = Duration::from_millis(100);

// The state machine only observes the time whenever its timers are updated.
const TICK_INTERVAL: Duration = Duration::from_millis(250);

const RETRY_BACKOFF_MIN: Duration = Duration::from_secs(30);
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(120);

// The number of the handshake initiations that are sent to an endpoint until
// the next one is tried.
pub const HANDSHAKES_PER_ENDPOINT: u32 = 2;

// The number of the handshake initiations of every retry once a peer is known
// to be unreachable.
const HANDSHAKES_PER_RETRY: u32 = 3;

pub const FAILING_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub id: String,
    pub public_key: [u8; 32],
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
    pub endpoints: Vec<SocketAddr>,
    pub cidrs: Vec<IpNetwork>,
    pub keepalive: Option<Duration>,
}

pub struct Keys {
    pub private_key: StaticSecret,
    pub public_key: PublicKey,
    pub index_table: IndexTable,
    pub rate_limiter: Arc<RateLimiter>,
}

// Peer drives the WireGuard state machine of a single Gateway. It does no I/O
// by itself: the packets to be sent are appended to out. All the times are
// those of clock::now.
pub struct Peer {
    pub cfg: PeerConfig,
    pub endpoint: Option<SocketAddr>,
    // The endpoints are None until they are resolved for the first time.
    endpoints: Option<Endpoints>,
    tunn: Tunn,
    queue: VecDeque<Packet>,
    queue_size: usize,
    ticked_at: Option<Duration>,
    needs_tick: bool,
    // The last unanswered handshake initiation.
    handshake_sent_at: Option<Duration>,
    // The last handshake that has been answered by the peer itself.
    responded_at: Option<Duration>,
    session_at: Option<Duration>,
    is_initiator: bool,
    // The first data packet that has not been answered yet.
    data_sent_at: Option<Duration>,
    // The first data packet that has not been acknowledged yet.
    data_received_at: Option<Duration>,
    // The last packet in any direction.
    packet_at: Duration,
    unanswered: u32,
    has_connected: bool,
    failing_since: Option<Duration>,
    retry_at: Option<Duration>,
    retries: u32,
}

impl Peer {
    pub fn new(cfg: PeerConfig, keys: &Keys, queue_size: usize, now: Duration) -> Peer {
        // The persistent keepalives are sent by the peer itself in order to be
        // aligned with those of the other peers.
        let tunn = Tunn::new(
            keys.private_key.clone(),
            PublicKey::from(cfg.public_key),
            get_preshared_key(&cfg),
            None,
            keys.index_table.clone(),
            keys.rate_limiter.clone(),
        );

        Peer {
            endpoint: cfg.endpoints.first().copied(),
            endpoints: None,
            cfg,
            tunn,
            queue: VecDeque::new(),
            queue_size,
            ticked_at: None,
            needs_tick: false,
            handshake_sent_at: None,
            responded_at: None,
            session_at: None,
            is_initiator: false,
            data_sent_at: None,
            data_received_at: None,
            packet_at: now,
            unanswered: 0,
            has_connected: false,
            failing_since: None,
            retry_at: None,
            retries: 0,
        }
    }

    // update sets the config of the peer. The current session is kept.
    pub fn update(&mut self, cfg: PeerConfig, now: Duration, out: &mut Vec<Packet>) {
        let is_psk_changed = cfg.preshared_key != self.cfg.preshared_key;
        self.cfg = cfg;

        if is_psk_changed {
            debug!("Updating the preshared key of the gw: {}", self.cfg.id);
            self.tunn.set_preshared_key(get_preshared_key(&self.cfg));
            if self.failing_since.is_some() {
                self.restart(now, out);
            }
        }
    }

    pub fn set_endpoints(&mut self, endpoints: Endpoints) {
        if self
            .endpoint
            .is_none_or(|cur| !endpoints.get_routable().contains(&cur))
        {
            self.endpoint = endpoints.addrs.first().copied();
        }

        self.endpoints = Some(endpoints);
    }

    pub fn is_resolved(&self) -> bool {
        self.endpoints.is_some()
    }

    fn rotate_endpoint(&mut self) {
        let addrs = match &self.endpoints {
            Some(endpoints) if !endpoints.addrs.is_empty() => &endpoints.addrs,
            _ => return,
        };

        let idx = addrs
            .iter()
            .position(|addr| Some(*addr) == self.endpoint)
            .map(|idx| (idx + 1) % addrs.len())
            .unwrap_or(0);

        if self.endpoint != Some(addrs[idx]) {
            self.endpoint = Some(addrs[idx]);
            debug!(
                "Trying another address of the gw: {}: {}",
                self.cfg.id, addrs[idx]
            );
        }
    }

    // on_send_failed is called whenever the endpoint is known to be unusable.
    pub fn on_send_failed(&mut self) {
        if self.handshake_sent_at.is_some() {
            self.rotate_endpoint();
        }
    }

    pub fn is_connected(&self, now: Duration) -> bool {
        self.session_at
            .is_some_and(|t| now.saturating_sub(t) < REJECT_AFTER_TIME)
    }

    // is_healthy returns whether the peer has been reachable. An idle peer
    // remains healthy even though it has no session.
    pub fn is_healthy(&self, now: Duration) -> bool {
        self.has_connected && !self.is_failing(now)
    }

    pub fn is_failing(&self, now: Duration) -> bool {
        self.failing_since
            .is_some_and(|t| now.saturating_sub(t) >= FAILING_TIMEOUT)
    }

    // is_active returns whether the peer must remain reachable. An idle peer
    // starts its handshake once there is a packet to be sent.
    pub fn is_active(&self, now: Duration) -> bool {
        self.cfg.keepalive.is_some()
            || self.is_connected(now)
            || self.failing_since.is_some()
            || !self.queue.is_empty()
    }

    // verify checks that the peer is still reachable unless it is already
    // being checked.
    pub fn verify(&mut self, now: Duration, out: &mut Vec<Packet>) {
        let is_recent =
            |t: Option<Duration>| t.is_some_and(|t| now.saturating_sub(t) < HANDSHAKE_TIMEOUT);

        if is_recent(self.handshake_sent_at) || is_recent(self.session_at) {
            return;
        }

        self.restart(now, out);
    }

    // is_handshake_sent returns whether a handshake that has started since the
    // given time is still in progress.
    pub fn is_handshake_sent(&self, since: Duration) -> bool {
        self.handshake_sent_at.is_some_and(|t| t >= since)
    }

    // restart starts a new handshake immediately. The current session, if any,
    // is used until the handshake completes.
    pub fn restart(&mut self, now: Duration, out: &mut Vec<Packet>) {
        self.unanswered = 0;
        self.retries = 0;
        self.start(now, out);
    }

    fn start(&mut self, now: Duration, out: &mut Vec<Packet>) {
        self.retry_at = None;

        if self.is_connected(now) {
            let sent_at = self.handshake_sent_at.take();
            self.tick(now, out);
            if self.handshake_sent_at.is_some() {
                return;
            }
            self.handshake_sent_at = sent_at;
        } else {
            self.reset(now);
        }

        self.send_handshake(true, now, out);
    }

    // reset drops the sessions and the current handshake.
    fn reset(&mut self, now: Duration) {
        self.tunn.reset();
        self.ticked_at = Some(now);
        self.needs_tick = false;
        self.handshake_sent_at = None;
        self.responded_at = None;
        self.session_at = None;
        self.data_sent_at = None;
        self.data_received_at = None;
    }

    // send encrypts a packet. It returns false if any packet is dropped.
    pub fn send(&mut self, pkt: Packet, now: Duration, out: &mut Vec<Packet>) -> bool {
        self.tick_stale(now, out);

        let pkt = match self.tunn.encapsulate_with_session(pkt) {
            Ok(pkt) => {
                self.on_data_sent(now);
                out.push(pkt.into());
                return true;
            }
            Err(pkt) => pkt,
        };

        let mut ret = true;
        if self.queue.len() >= self.queue_size {
            self.queue.pop_front();
            ret = false;
        }
        self.queue.push_back(pkt);

        if self.handshake_sent_at.is_none() {
            // The handshake that is initiated by the Gateway is only complete
            // once it is confirmed by the Gateway.
            let is_unconfirmed = self
                .responded_at
                .is_some_and(|t| now.saturating_sub(t) >= HANDSHAKE_TIMEOUT);

            self.retry_at = None;
            self.send_handshake(is_unconfirmed, now, out);
        }

        ret
    }

    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    // clear_queue returns the number of the dropped packets.
    pub fn clear_queue(&mut self) -> usize {
        let ret = self.queue.len();
        self.queue.clear();
        ret
    }

    pub fn retain_queue(&mut self, f: impl Fn(&[u8]) -> bool) -> usize {
        let len = self.queue.len();
        self.queue.retain(|pkt| f(pkt));
        len - self.queue.len()
    }

    // receive handles a packet of the peer. It returns the decrypted packet,
    // if any.
    pub fn receive(
        &mut self,
        kind: WgKind,
        src: SocketAddr,
        now: Duration,
        out: &mut Vec<Packet>,
    ) -> Option<Packet> {
        self.tick_stale(now, out);

        let is_response = matches!(kind, WgKind::HandshakeResp(_));

        match self.tunn.handle_incoming_packet(kind) {
            TunnResult::Done => None,
            TunnResult::Err(err) => {
                tracing::trace!(
                    "Could not handle packet of the gw: {}: {err:?}",
                    self.cfg.id
                );
                None
            }
            TunnResult::WriteToNetwork(pkt) => {
                self.on_received(src, now);
                self.on_session(is_response, now);
                out.push(pkt.into());
                self.flush_queue(now, out);
                None
            }
            TunnResult::WriteToTunnel(pkt) => {
                self.on_received(src, now);
                self.responded_at = None;
                self.flush_queue(now, out);

                if pkt.is_empty() {
                    return None;
                }

                self.data_received_at.get_or_insert(now);
                if self.is_rekey_due(REKEY_AFTER_TIME_RECV, now) {
                    self.needs_tick = true;
                }

                Some(pkt)
            }
        }
    }

    fn flush_queue(&mut self, now: Duration, out: &mut Vec<Packet>) {
        while let Some(pkt) = self.queue.pop_front() {
            match self.tunn.encapsulate_with_session(pkt) {
                Ok(pkt) => {
                    self.on_data_sent(now);
                    out.push(pkt.into());
                }
                Err(pkt) => {
                    self.queue.push_front(pkt);
                    return;
                }
            }
        }
    }

    fn is_rekey_due(&self, age: Duration, now: Duration) -> bool {
        self.is_initiator
            && self.handshake_sent_at.is_none()
            && self
                .session_at
                .is_some_and(|t| now.saturating_sub(t) >= age)
    }

    fn on_received(&mut self, src: SocketAddr, now: Duration) {
        if self.endpoint != Some(src) {
            debug!("The gw: {} is now at: {src}", self.cfg.id);
            self.endpoint = Some(src);
        }

        self.packet_at = now;
        self.data_sent_at = None;
    }

    fn on_session(&mut self, is_initiator: bool, now: Duration) {
        debug!(
            "Completed the WireGuard handshake of the gw: {}",
            self.cfg.id
        );

        self.has_connected = true;
        self.is_initiator = is_initiator;
        self.session_at = Some(now);
        self.responded_at = (!is_initiator).then_some(now);
        self.handshake_sent_at = None;
        self.unanswered = 0;
        self.failing_since = None;
        self.retry_at = None;
        self.retries = 0;
    }

    fn on_data_sent(&mut self, now: Duration) {
        self.packet_at = now;
        self.data_received_at = None;
        self.data_sent_at.get_or_insert(now);

        if self.is_rekey_due(REKEY_AFTER_TIME, now) {
            self.needs_tick = true;
        }
    }

    fn on_handshake_sent(&mut self, now: Duration) {
        if self.unanswered > 0 && self.unanswered.is_multiple_of(HANDSHAKES_PER_ENDPOINT) {
            self.rotate_endpoint();
        }

        self.unanswered += 1;
        self.handshake_sent_at = Some(now);
        self.failing_since.get_or_insert(now);
        self.packet_at = now;
        self.data_received_at = None;
    }

    fn send_handshake(&mut self, force: bool, now: Duration, out: &mut Vec<Packet>) {
        if let Some(pkt) = self.tunn.format_handshake_initiation(force) {
            self.on_handshake_sent(now);
            out.push(pkt.into());
        }
    }

    fn tick_stale(&mut self, now: Duration, out: &mut Vec<Packet>) {
        if self
            .ticked_at
            .is_none_or(|t| now.saturating_sub(t) >= TICK_INTERVAL)
        {
            self.tick(now, out);
        }
    }

    fn tick(&mut self, now: Duration, out: &mut Vec<Packet>) {
        self.ticked_at = Some(now);
        self.needs_tick = false;

        let is_handshake_due = self
            .handshake_sent_at
            .is_some_and(|t| now.saturating_sub(t) >= HANDSHAKE_TIMEOUT);

        if is_handshake_due
            && self.retries > 0
            && self.unanswered >= HANDSHAKES_PER_RETRY
            && !self.is_connected(now)
        {
            self.on_expired(now);
            self.reset(now);
            return;
        }

        match self.tunn.update_timers() {
            Ok(Some(kind)) => {
                if let WgKind::HandshakeInit(_) = kind {
                    self.data_sent_at = None;
                    self.on_handshake_sent(now);
                } else {
                    self.packet_at = now;
                    self.data_received_at = None;
                }
                out.push(kind.into());
            }
            Ok(None) => {
                if is_handshake_due {
                    self.handshake_sent_at = None;
                }
            }
            Err(_) => self.on_expired(now),
        }

        let is_due = |t: Option<Duration>, timeout: Duration| {
            t.is_some_and(|t| now.saturating_sub(t) >= timeout)
        };

        if is_due(self.data_sent_at, NEW_HANDSHAKE_TIMEOUT) {
            self.data_sent_at = None;
        }
        if is_due(self.data_received_at, PASSIVE_KEEPALIVE_TIMEOUT) {
            self.data_received_at = None;
        }
    }

    // on_expired is called once the handshake is abandoned or once the keys of
    // an idle peer are erased.
    fn on_expired(&mut self, now: Duration) {
        self.session_at = None;
        self.data_sent_at = None;
        self.data_received_at = None;
        self.responded_at = None;

        if self.handshake_sent_at.take().is_none() {
            return;
        }

        debug!("Could not reach the gw: {}", self.cfg.id);

        self.queue.clear();
        self.unanswered = 0;
        self.retries += 1;
        self.retry_at = Some(now + get_backoff(self.retries, RETRY_BACKOFF_MIN, RETRY_BACKOFF_MAX));
    }

    // get_deadline returns when on_timer must be called. A peer without a
    // persistent keepalive only retries by itself if should_retry is set.
    pub fn get_deadline(&self, should_retry: bool) -> Option<Duration> {
        let mut ret: Option<Duration> = None;
        let mut add = |t: Option<Duration>, timeout: Duration| {
            if let Some(t) = t {
                let t = t + timeout;
                ret = Some(ret.map_or(t, |cur| cur.min(t)));
            }
        };

        if self.needs_tick {
            add(self.ticked_at, TICK_INTERVAL);
        }

        if self.handshake_sent_at.is_some() {
            add(self.handshake_sent_at, HANDSHAKE_TIMEOUT);
        } else {
            add(self.data_sent_at, NEW_HANDSHAKE_TIMEOUT);
            add(self.data_received_at, PASSIVE_KEEPALIVE_TIMEOUT);
            add(self.get_keepalive_deadline(), Duration::ZERO);
        }

        if self.cfg.keepalive.is_some() || should_retry {
            add(self.retry_at, Duration::ZERO);
        }

        if let Some(t) = self.session_at {
            let is_expired = self
                .ticked_at
                .is_some_and(|now| now.saturating_sub(t) >= REJECT_AFTER_TIME);
            let timeout = if is_expired {
                ZEROIZE_AFTER_TIME
            } else {
                REJECT_AFTER_TIME
            };
            add(Some(t), timeout + SESSION_TIMEOUT_MARGIN);
        }

        // A timer that is not due yet must never cause a busy loop.
        ret.map(|ret| ret.max(self.ticked_at.unwrap_or_default() + TICK_INTERVAL))
    }

    pub fn get_keepalive_deadline(&self) -> Option<Duration> {
        if self.handshake_sent_at.is_some() || self.retry_at.is_some() {
            return None;
        }

        self.cfg.keepalive.map(|d| self.packet_at + d)
    }

    pub fn on_timer(&mut self, should_retry: bool, now: Duration, out: &mut Vec<Packet>) {
        if self.retry_at.is_some_and(|t| t <= now) && (self.cfg.keepalive.is_some() || should_retry)
        {
            debug!("Trying to reach the gw again: {}", self.cfg.id);
            self.start(now, out);
            return;
        }

        self.tick(now, out);
    }

    // send_keepalive keeps the session and the NAT mappings alive.
    pub fn send_keepalive(&mut self, now: Duration, out: &mut Vec<Packet>) {
        self.tick_stale(now, out);

        if self.handshake_sent_at.is_some() || self.retry_at.is_some() {
            return;
        }

        if !self.is_connected(now) || self.is_rekey_due(REKEY_AFTER_TIME, now) {
            self.send_handshake(!self.is_connected(now), now, out);
            return;
        }

        if let Ok(pkt) = self
            .tunn
            .encapsulate_with_session(Packet::from_bytes(BytesMut::new()))
        {
            self.packet_at = now;
            self.data_received_at = None;
            out.push(pkt.into());
            return;
        }

        self.send_handshake(false, now, out);
    }
}

fn get_preshared_key(cfg: &PeerConfig) -> Option<PresharedKey> {
    cfg.preshared_key
        .as_ref()
        .map(|key| PresharedKey::copy_from(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEEPALIVE: Duration = Duration::from_secs(30);

    struct TestPeer {
        peer: Peer,
        keys: Keys,
        addr: SocketAddr,
    }

    fn get_keys(key: u8) -> Keys {
        let private_key = StaticSecret::from([key; 32]);
        let public_key = PublicKey::from(&private_key);

        Keys {
            rate_limiter: Arc::new(RateLimiter::new(&public_key, 100)),
            index_table: IndexTable::from_os_rng(),
            private_key,
            public_key,
        }
    }

    fn get_peer_config(public_key: &PublicKey) -> PeerConfig {
        PeerConfig {
            id: "gw-1".to_string(),
            public_key: *public_key.as_bytes(),
            preshared_key: None,
            endpoints: vec![
                "192.0.2.1:51820".parse().unwrap(),
                "192.0.2.2:51820".parse().unwrap(),
            ],
            cidrs: Vec::new(),
            keepalive: Some(KEEPALIVE),
        }
    }

    fn get_test_peers(now: Duration) -> (TestPeer, TestPeer) {
        let keys = [get_keys(1), get_keys(2)];
        let public_keys = [keys[0].public_key, keys[1].public_key];

        let mut ret = keys.into_iter().enumerate().map(|(i, keys)| TestPeer {
            peer: Peer::new(get_peer_config(&public_keys[1 - i]), &keys, 4, now),
            keys,
            addr: SocketAddr::from(([192, 0, 2, 1], 51820 + i as u16)),
        });

        (ret.next().unwrap(), ret.next().unwrap())
    }

    impl TestPeer {
        fn receive(
            &mut self,
            pkts: Vec<Packet>,
            src: SocketAddr,
            now: Duration,
        ) -> (Vec<Packet>, Vec<Vec<u8>>) {
            let mut out = Vec::new();
            let mut ret = Vec::new();
            for pkt in pkts {
                let kind = self.keys.rate_limiter.verify_packet(src, pkt).unwrap();
                if let Some(pkt) = self.peer.receive(kind, src, now, &mut out) {
                    ret.push(pkt.to_vec());
                }
            }
            (out, ret)
        }
    }

    // exchange delivers the packets until there is none and it returns the
    // decrypted packets of b.
    fn exchange(
        a: &mut TestPeer,
        b: &mut TestPeer,
        mut pkts: Vec<Packet>,
        now: Duration,
    ) -> Vec<Vec<u8>> {
        let mut ret = Vec::new();
        while !pkts.is_empty() {
            let (out, received) = b.receive(pkts, a.addr, now);
            ret.extend(received);
            (pkts, _) = a.receive(out, b.addr, now);
        }
        ret
    }

    fn get_packet(b: u8) -> Packet {
        Packet::from_bytes(BytesMut::from(&[b; 32][..]))
    }

    #[test]
    fn test_peer() {
        let now = crate::clock::now();
        let (mut a, mut b) = get_test_peers(now);
        assert!(!a.peer.is_connected(now));
        assert!(!a.peer.is_healthy(now));

        // The packets are queued until the handshake completes.
        let mut out = Vec::new();
        for i in 0..4 {
            assert!(a.peer.send(get_packet(i), now, &mut out));
        }
        assert!(!a.peer.send(get_packet(4), now, &mut out));
        assert_eq!(a.peer.queue_len(), 4);
        assert_eq!(out.len(), 1);
        assert_eq!(a.peer.get_deadline(false), Some(now + HANDSHAKE_TIMEOUT));

        let ret = exchange(&mut a, &mut b, out, now);
        assert_eq!(ret, [[1u8; 32], [2; 32], [3; 32], [4; 32]]);
        assert_eq!(a.peer.queue_len(), 0);
        assert!(a.peer.is_connected(now) && b.peer.is_connected(now));
        assert!(a.peer.is_healthy(now));
        assert_eq!(b.peer.endpoint, Some(a.addr));

        // The data is not acknowledged yet.
        assert_eq!(
            a.peer.get_deadline(false),
            Some(now + NEW_HANDSHAKE_TIMEOUT)
        );
        assert_eq!(
            b.peer.get_deadline(false),
            Some(now + PASSIVE_KEEPALIVE_TIMEOUT)
        );

        let mut out = Vec::new();
        assert!(b.peer.send(get_packet(5), now, &mut out));
        assert_eq!(exchange(&mut b, &mut a, out, now), [[5u8; 32]]);

        // Only the keepalive is left once everything is acknowledged.
        let mut out = Vec::new();
        a.peer.send_keepalive(now, &mut out);
        assert_eq!(out.len(), 1);
        assert!(exchange(&mut a, &mut b, out, now).is_empty());
        assert_eq!(a.peer.get_deadline(false), Some(now + KEEPALIVE));

        a.peer.cfg.keepalive = None;
        assert_eq!(
            a.peer.get_deadline(false),
            Some(now + REJECT_AFTER_TIME + SESSION_TIMEOUT_MARGIN)
        );
        assert!(!a.peer.is_connected(now + REJECT_AFTER_TIME));
    }

    #[test]
    fn test_preshared_key() {
        let now = crate::clock::now();
        let (mut a, mut b) = get_test_peers(now);

        let mut cfg = a.peer.cfg.clone();
        cfg.preshared_key = Some(Zeroizing::new([7; 32]));
        a.peer.update(cfg.clone(), now, &mut Vec::new());

        let mut out = Vec::new();
        a.peer.send(get_packet(1), now, &mut out);
        assert!(exchange(&mut a, &mut b, out, now).is_empty());
        assert!(!a.peer.is_connected(now));

        let mut cfg = b.peer.cfg.clone();
        cfg.preshared_key = Some(Zeroizing::new([7; 32]));
        b.peer.update(cfg, now, &mut Vec::new());

        // The initiations of the same timestamp are considered as replayed.
        std::thread::sleep(Duration::from_millis(50));

        let mut out = Vec::new();
        a.peer.restart(now, &mut out);
        assert_eq!(exchange(&mut a, &mut b, out, now), [[1u8; 32]]);
        assert!(a.peer.is_connected(now));
    }

    #[test]
    fn test_is_handshake_sent() {
        let now = crate::clock::now();
        let (mut a, mut b) = get_test_peers(now);
        assert!(!a.peer.is_handshake_sent(now));

        let mut out = Vec::new();
        a.peer.send(get_packet(1), now, &mut out);
        assert!(a.peer.is_handshake_sent(now));
        assert!(!a.peer.is_handshake_sent(now + Duration::from_millis(1)));

        exchange(&mut a, &mut b, out, now);
        assert!(!a.peer.is_handshake_sent(now));
    }

    #[test]
    fn test_unreachable() {
        let mut now = crate::clock::now();
        let (mut a, _) = get_test_peers(now);
        let addrs = a.peer.cfg.endpoints.clone();
        assert_eq!(a.peer.endpoint, Some(addrs[0]));

        a.peer.set_endpoints(Endpoints::new(addrs.clone(), 2));

        let mut endpoints = Vec::new();
        for _ in 0..5 {
            a.peer.send_handshake(true, now, &mut Vec::new());
            endpoints.push(a.peer.endpoint.unwrap());
            now += HANDSHAKE_TIMEOUT;
        }
        assert_eq!(
            endpoints,
            [addrs[0], addrs[0], addrs[1], addrs[1], addrs[0]]
        );
        assert!(a.peer.is_failing(now));

        // The handshake is retried later once it is abandoned.
        a.peer.on_expired(now);
        let retry_at = a.peer.retry_at.unwrap();
        assert!(retry_at >= now + RETRY_BACKOFF_MIN);
        assert_eq!(a.peer.get_deadline(false), Some(retry_at));
        assert!(a.peer.is_failing(now));

        a.peer.cfg.keepalive = None;
        assert_eq!(a.peer.get_deadline(false), None);
        assert_eq!(a.peer.get_deadline(true), Some(retry_at));

        let mut out = Vec::new();
        a.peer.on_timer(true, retry_at, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(a.peer.retry_at, None);

        // The next attempts give up earlier.
        now = retry_at;
        a.peer.unanswered = HANDSHAKES_PER_RETRY;
        a.peer.on_timer(true, now + HANDSHAKE_TIMEOUT, &mut out);
        assert_eq!(out.len(), 1);
        assert!(a.peer.retry_at.is_some());
    }

    #[test]
    fn test_set_endpoints() {
        let now = crate::clock::now();
        let (mut a, _) = get_test_peers(now);
        let addrs = a.peer.cfg.endpoints.clone();

        assert!(!a.peer.is_resolved());
        a.peer.set_endpoints(Endpoints::new(addrs.clone(), 2));
        assert!(a.peer.is_resolved());
        assert_eq!(a.peer.endpoint, Some(addrs[0]));

        // The current endpoint is kept as long as it is routable.
        let reversed = vec![addrs[1], addrs[0]];
        a.peer.set_endpoints(Endpoints::new(reversed.clone(), 2));
        assert_eq!(a.peer.endpoint, Some(addrs[0]));

        a.peer.set_endpoints(Endpoints::new(reversed, 1));
        assert_eq!(a.peer.endpoint, Some(addrs[1]));
    }
}
