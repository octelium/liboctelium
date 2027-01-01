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

#![allow(dead_code)]

pub mod wg;

use std::ffi::{CStr, CString, c_char, c_void};
#[cfg(windows)]
use std::net::UdpSocket;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use octelium::abi::*;
use octelium::capi::*;

const TUN_BUF_SIZE: usize = 128 * 1024;

const FLOW_READ_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_FLOW_PACKETS: usize = 8;

#[cfg(unix)]
pub type TunSocket = UnixDatagram;
#[cfg(windows)]
pub type TunSocket = UdpSocket;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub typ: u32,
    pub state: u32,
    pub error: i32,
    pub revision: u64,
    pub message: String,
    pub network_info: Option<NetworkInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkInfo {
    pub device_name: String,
    pub implementation_mode: u32,
    pub mtu: u32,
    pub is_dns_configured: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkConfig {
    pub generation: u64,
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    pub match_domains: Vec<String>,
    pub match_all_domains: bool,
    pub has_dns: bool,
    pub mtu: u32,
}

pub struct TestHost {
    pub tunnel: AtomicU64,
    pub tun_fd: AtomicI32,
    pub access_token: Mutex<String>,
    pub token_result: AtomicI32,
    pub network_result: AtomicI32,
    pub protect_result: AtomicI32,
    pub event_delay_ms: AtomicU64,
    pub running_events: AtomicU64,
    pub events: Mutex<Vec<Event>>,
    pub network_configs: Mutex<Vec<NetworkConfig>>,
    pub token_requests: AtomicU64,
    pub protected: Mutex<Vec<isize>>,
    pub flow_calls: AtomicU64,
    // The packet flow of the host is emulated over the socket of a TunPair.
    flow_sock: Mutex<Option<TunSocket>>,
    flow_read_tx: Mutex<Option<mpsc::Sender<()>>>,
    cond: Condvar,
}

impl TestHost {
    pub fn new() -> Arc<TestHost> {
        Arc::new(TestHost {
            tunnel: AtomicU64::new(0),
            tun_fd: AtomicI32::new(-1),
            access_token: Mutex::new("access-token".to_string()),
            token_result: AtomicI32::new(OCTELIUM_OK),
            network_result: AtomicI32::new(OCTELIUM_OK),
            protect_result: AtomicI32::new(0),
            event_delay_ms: AtomicU64::new(0),
            running_events: AtomicU64::new(0),
            events: Mutex::new(Vec::new()),
            network_configs: Mutex::new(Vec::new()),
            token_requests: AtomicU64::new(0),
            protected: Mutex::new(Vec::new()),
            flow_calls: AtomicU64::new(0),
            flow_sock: Mutex::new(None),
            flow_read_tx: Mutex::new(None),
            cond: Condvar::new(),
        })
    }

    pub fn get_opts(self: &Arc<Self>) -> octelium_tunnel_opts_t {
        octelium_tunnel_opts_t {
            ctx: Arc::as_ptr(self) as *mut c_void,
            on_event: Some(on_event),
            on_request: Some(on_request),
            protect_socket: Some(protect_socket),
            read_packets: cfg!(windows).then_some(read_packets),
            write_packets: cfg!(windows).then_some(write_packets),
            platform: OCTELIUM_PLATFORM_HOST,
            log_level: OCTELIUM_LOG_LEVEL_DEBUG,
            device_name: std::ptr::null(),
            root_certs: std::ptr::null(),
            insecure_tls: 0,
        }
    }

    pub fn get_native_opts(self: &Arc<Self>) -> octelium_tunnel_opts_t {
        octelium_tunnel_opts_t {
            platform: OCTELIUM_PLATFORM_NATIVE,
            read_packets: None,
            write_packets: None,
            ..self.get_opts()
        }
    }

    #[cfg(unix)]
    pub fn set_tun(&self, tun: &TunPair) {
        self.tun_fd
            .store(tun.tunnel_side.as_raw_fd(), Ordering::SeqCst);
    }

    #[cfg(windows)]
    pub fn set_tun(&self, tun: &TunPair) {
        self.set_flow(tun);
    }

    fn set_flow(&self, tun: &TunPair) {
        *self.flow_sock.lock().unwrap() = Some(tun.tunnel_side.try_clone().unwrap());
    }

    pub fn new_tunnel(self: &Arc<Self>) -> TunnelGuard {
        self.new_tunnel_with_opts(&self.get_opts())
    }

    // new_insecure_tunnel accepts the self-signed certificates of the test
    // Gateways.
    pub fn new_insecure_tunnel(self: &Arc<Self>) -> TunnelGuard {
        self.new_tunnel_with_opts(&octelium_tunnel_opts_t {
            insecure_tls: 1,
            ..self.get_opts()
        })
    }

    pub fn new_tunnel_with_opts(self: &Arc<Self>, opts: &octelium_tunnel_opts_t) -> TunnelGuard {
        let mut tunnel = 0;
        let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, opts, &mut tunnel) };
        assert_eq!(ret, OCTELIUM_OK, "{}", get_last_error());
        self.tunnel.store(tunnel, Ordering::SeqCst);
        if opts.read_packets.is_some() {
            self.run_flow(tunnel);
        }
        TunnelGuard {
            id: tunnel,
            _host: self.clone(),
        }
    }

    fn run_flow(self: &Arc<Self>, tunnel: u64) {
        let (read_tx, read_rx) = mpsc::channel();
        *self.flow_read_tx.lock().unwrap() = Some(read_tx);

        let host = Arc::downgrade(self);
        std::thread::spawn(move || {
            for _ in read_rx {
                let Some(host) = host.upgrade() else {
                    return;
                };
                let sock = host
                    .flow_sock
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|sock| sock.try_clone().unwrap());
                drop(host);

                if send_flow_packets(tunnel, sock.as_ref()) != OCTELIUM_OK {
                    return;
                }
            }
        });
    }

    // new_flow_tunnel exchanges the packets of the TunPair without passing its
    // file descriptor to the tunnel.
    pub fn new_flow_tunnel(
        self: &Arc<Self>,
        tun: &TunPair,
        opts: &octelium_tunnel_opts_t,
    ) -> TunnelGuard {
        self.set_flow(tun);

        self.new_tunnel_with_opts(&octelium_tunnel_opts_t {
            read_packets: Some(read_packets),
            write_packets: Some(write_packets),
            ..*opts
        })
    }

    pub fn get_states(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.typ == OCTELIUM_EVENT_STATE)
            .cloned()
            .collect()
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.typ == OCTELIUM_EVENT_LOG)
            .map(|e| e.message.clone())
            .collect()
    }

    pub fn get_network_info(&self) -> Option<NetworkInfo> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e.typ == OCTELIUM_EVENT_NETWORK)
            .and_then(|e| e.network_info.clone())
    }

    pub fn wait_state(&self, state: u32, timeout: Duration) -> Event {
        self.wait_state_with(|e| e.state == state, timeout)
    }

    pub fn wait_error(&self, error: i32, timeout: Duration) -> Event {
        self.wait_state_with(|e| e.error == error, timeout)
    }

    pub fn wait_revision(&self, revision: u64, timeout: Duration) -> Event {
        self.wait_state_with(|e| e.revision == revision, timeout)
    }

    fn wait_state_with(&self, f: impl Fn(&Event) -> bool, timeout: Duration) -> Event {
        let deadline = Instant::now() + timeout;
        let mut events = self.events.lock().unwrap();
        loop {
            if let Some(ev) = events
                .iter()
                .rev()
                .find(|e| e.typ == OCTELIUM_EVENT_STATE)
                .filter(|e| f(e))
            {
                return ev.clone();
            }

            let now = Instant::now();
            if now >= deadline {
                drop(events);
                panic!(
                    "Timed out waiting for the state. States: {:?}",
                    self.get_states()
                );
            }

            events = self.cond.wait_timeout(events, deadline - now).unwrap().0;
        }
    }

    pub fn wait_network_configs(&self, n: usize, timeout: Duration) -> Vec<NetworkConfig> {
        let deadline = Instant::now() + timeout;
        loop {
            let ret = self.network_configs.lock().unwrap().clone();
            if ret.len() >= n {
                return ret;
            }
            assert!(
                Instant::now() < deadline,
                "Timed out waiting for network configs"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

// TunnelGuard frees the tunnel once it is dropped.
pub struct TunnelGuard {
    id: u64,
    _host: Arc<TestHost>,
}

impl TunnelGuard {
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        octelium_tunnel_free(self.id);
    }
}

pub fn get_last_error() -> String {
    unsafe { CStr::from_ptr(octelium_last_error()) }
        .to_string_lossy()
        .into_owned()
}

unsafe fn get_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

unsafe fn get_strings(ptr: *const *const c_char, len: usize) -> Vec<String> {
    if len == 0 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(ptr, len) }
        .iter()
        .map(|s| unsafe { get_string(*s) })
        .collect()
}

unsafe fn get_prefixes(ptr: *const octelium_prefix_t, len: usize) -> Vec<String> {
    if len == 0 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(ptr, len) }
        .iter()
        .map(|p| format!("{}/{}", unsafe { get_string(p.address) }, p.prefix_len))
        .collect()
}

unsafe extern "C" fn on_event(ctx: *mut c_void, event: *const octelium_event_t) {
    let host = unsafe { &*(ctx as *const TestHost) };
    let event = unsafe { &*event };

    let ev = Event {
        typ: event.typ,
        state: event.state,
        error: event.error,
        revision: event.revision,
        message: unsafe { get_string(event.message) },
        network_info: unsafe { event.network_info.as_ref() }.map(|info| NetworkInfo {
            device_name: unsafe { get_string(info.device_name) },
            implementation_mode: info.implementation_mode,
            mtu: info.mtu,
            is_dns_configured: info.is_dns_configured != 0,
        }),
    };

    if std::env::var("OCTELIUM_TEST_LOGS").is_ok() {
        eprintln!("event: {ev:?}");
    }

    host.running_events.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(
        host.event_delay_ms.load(Ordering::SeqCst),
    ));
    host.running_events.fetch_sub(1, Ordering::SeqCst);

    host.events.lock().unwrap().push(ev);
    host.cond.notify_all();
}

unsafe extern "C" fn on_request(
    ctx: *mut c_void,
    request_id: u64,
    request: *const octelium_request_t,
) {
    let host = unsafe { &*(ctx as *const TestHost) };
    let request = unsafe { &*request };
    let tunnel = host.tunnel.load(Ordering::SeqCst);

    match request.typ {
        OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG => {
            let cfg = unsafe { &*request.network_config };
            let mut ret = NetworkConfig {
                generation: cfg.generation,
                addresses: unsafe { get_prefixes(cfg.addresses, cfg.addresses_len) },
                routes: unsafe { get_prefixes(cfg.routes, cfg.routes_len) },
                mtu: cfg.mtu,
                ..Default::default()
            };

            if let Some(dns) = unsafe { cfg.dns.as_ref() } {
                ret.has_dns = true;
                ret.dns_servers = unsafe { get_strings(dns.servers, dns.servers_len) };
                ret.search_domains =
                    unsafe { get_strings(dns.search_domains, dns.search_domains_len) };
                ret.match_domains =
                    unsafe { get_strings(dns.match_domains, dns.match_domains_len) };
                ret.match_all_domains = dns.match_all_domains != 0;
            }

            host.network_configs.lock().unwrap().push(ret);

            let resp = octelium_response_t {
                result: host.network_result.load(Ordering::SeqCst),
                message: std::ptr::null(),
                tun_fd: host.tun_fd.load(Ordering::SeqCst),
                access_token: std::ptr::null(),
            };

            let ret = unsafe { octelium_tunnel_complete_request(tunnel, request_id, &resp) };
            if ret != OCTELIUM_OK {
                eprintln!("Could not complete the request: {}", get_last_error());
            }
        }
        OCTELIUM_REQUEST_GET_ACCESS_TOKEN => {
            host.token_requests.fetch_add(1, Ordering::SeqCst);

            let token = CString::new(host.access_token.lock().unwrap().clone()).unwrap_or_default();
            let resp = octelium_response_t {
                result: host.token_result.load(Ordering::SeqCst),
                message: c"Authentication is required".as_ptr(),
                tun_fd: -1,
                access_token: token.as_ptr(),
            };

            unsafe { octelium_tunnel_complete_request(tunnel, request_id, &resp) };
        }
        _ => panic!("Unknown request type: {}", request.typ),
    }
}

unsafe extern "C" fn protect_socket(ctx: *mut c_void, socket: isize) -> i32 {
    let host = unsafe { &*(ctx as *const TestHost) };
    host.protected.lock().unwrap().push(socket);
    host.protect_result.load(Ordering::SeqCst)
}

unsafe extern "C" fn read_packets(ctx: *mut c_void) {
    let host = unsafe { &*(ctx as *const TestHost) };
    host.flow_calls.fetch_add(1, Ordering::SeqCst);

    if let Some(read_tx) = host.flow_read_tx.lock().unwrap().as_ref() {
        let _ = read_tx.send(());
    }
}

unsafe extern "C" fn write_packets(
    ctx: *mut c_void,
    packets: *const octelium_packet_t,
    packets_len: usize,
) {
    let host = unsafe { &*(ctx as *const TestHost) };
    host.flow_calls.fetch_add(1, Ordering::SeqCst);

    let sock = host.flow_sock.lock().unwrap();
    for pkt in unsafe { std::slice::from_raw_parts(packets, packets_len) } {
        let pkt = unsafe { std::slice::from_raw_parts(pkt.data, pkt.len) };
        sock.as_ref().unwrap().send(pkt).unwrap();
    }
}

// send_flow_packets sends an empty list if there is nothing to be read in time.
fn send_flow_packets(tunnel: u64, sock: Option<&TunSocket>) -> i32 {
    let mut bufs: Vec<Vec<u8>> = Vec::new();

    if let Some(sock) = sock {
        let mut buf = vec![0u8; 65536];

        sock.set_read_timeout(Some(FLOW_READ_TIMEOUT)).unwrap();
        while bufs.len() < MAX_FLOW_PACKETS
            && let Ok(n) = sock.recv(&mut buf)
        {
            bufs.push(buf[..n].to_vec());
            sock.set_read_timeout(Some(Duration::from_millis(1)))
                .unwrap();
        }
    } else {
        std::thread::sleep(FLOW_READ_TIMEOUT);
    }

    let pkts: Vec<octelium_packet_t> = bufs
        .iter()
        .map(|buf| octelium_packet_t {
            data: buf.as_ptr(),
            len: buf.len(),
        })
        .collect();

    unsafe { octelium_tunnel_send_packets(tunnel, pkts.as_ptr(), pkts.len()) }
}

// TunPair is a pair of connected datagram sockets that emulates a TUN
// interface. The tunnel uses the first socket while the test uses the second
// one as the OS side of the interface.
pub struct TunPair {
    pub tunnel_side: TunSocket,
    pub os_side: TunSocket,
}

#[cfg(unix)]
fn new_socket_pair() -> (TunSocket, TunSocket) {
    UnixDatagram::pair().unwrap()
}

#[cfg(windows)]
fn new_socket_pair() -> (TunSocket, TunSocket) {
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.connect(b.local_addr().unwrap()).unwrap();
    b.connect(a.local_addr().unwrap()).unwrap();

    (a, b)
}

impl TunPair {
    pub fn new() -> TunPair {
        let (tunnel_side, os_side) = new_socket_pair();
        for sock in [&tunnel_side, &os_side] {
            let sock = socket2::SockRef::from(sock);
            sock.set_send_buffer_size(TUN_BUF_SIZE).unwrap();
            sock.set_recv_buffer_size(TUN_BUF_SIZE).unwrap();
        }
        os_side
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        TunPair {
            tunnel_side,
            os_side,
        }
    }

    pub fn send(&self, pkt: &[u8]) {
        self.os_side.send(pkt).unwrap();
    }

    pub fn recv(&self) -> Vec<u8> {
        self.try_recv(Duration::from_secs(10))
            .expect("Timed out waiting for a packet from the tunnel")
    }

    pub fn try_recv(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.os_side.set_read_timeout(Some(timeout)).unwrap();

        let mut buf = vec![0u8; 65536];
        let n = self.os_side.recv(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    }

    // wait_recv waits for the given packet while skipping the stale ones.
    pub fn wait_recv(&self, pkt: &[u8], timeout: Duration) -> bool {
        self.wait_recv_with(|got| got == pkt, timeout)
    }

    pub fn wait_recv_with(&self, f: impl Fn(&[u8]) -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match self.try_recv(remaining) {
                Some(got) if f(&got) => return true,
                Some(_) => continue,
                None => return false,
            }
        }
        false
    }
}

// is_ipv4_udp_packet returns whether the packet has the given UDP payload
// regardless of the other fields of its headers.
pub fn is_ipv4_udp_packet(pkt: &[u8], src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> bool {
    pkt.len() == 28 + payload.len()
        && pkt[9] == 17
        && pkt[12..16] == src
        && pkt[16..20] == dst
        && &pkt[28..] == payload
}

pub fn get_ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    get_ipv4_udp_packet_with_ports(src, 40000, dst, 5353, payload)
}

pub fn get_ipv4_udp_packet_with_ports(
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut ret = vec![0u8; total];

    ret[0] = 0x45;
    ret[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ret[8] = 64;
    ret[9] = 17;
    ret[12..16].copy_from_slice(&src);
    ret[16..20].copy_from_slice(&dst);

    let mut sum: u32 = 0;
    for i in (0..20).step_by(2) {
        sum += u16::from_be_bytes([ret[i], ret[i + 1]]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ret[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());

    ret[20..22].copy_from_slice(&src_port.to_be_bytes());
    ret[22..24].copy_from_slice(&dst_port.to_be_bytes());
    ret[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    ret[28..].copy_from_slice(payload);

    ret
}

pub struct GatewaySpec {
    pub id: String,
    pub hostname: String,
    pub addresses: Vec<String>,
    pub cidrs: Vec<String>,
    pub wireguard: Option<(String, i32)>,
    pub use_preshared_key: bool,
    pub quicv0: Option<i32>,
}

pub struct ConfigSpec {
    pub domain: String,
    pub tunnel_mode: u32,
    pub implementation_mode: u32,
    pub dns_mode: u32,
    pub l3_mode: u32,
    pub mtu: i32,
    pub pref_mtu: i32,
    pub keepalive_seconds: i32,
    pub key: Option<[u8; 32]>,
    pub preshared_key_root: Vec<u8>,
    pub addresses: Vec<(String, String)>,
    pub cidr: (String, String),
    pub dns_servers: Vec<String>,
    pub gateways: Vec<GatewaySpec>,
}

impl ConfigSpec {
    pub fn with_c<R>(&self, f: impl FnOnce(&octelium_config_t) -> R) -> R {
        let mut strs: Vec<CString> = Vec::new();
        let mut cstr = |s: &str| -> *const c_char {
            if s.is_empty() {
                return std::ptr::null();
            }
            let c = CString::new(s).unwrap();
            let ret = c.as_ptr();
            strs.push(c);
            ret
        };

        let domain = cstr(&self.domain);

        let addresses: Vec<octelium_dual_stack_network_t> = self
            .addresses
            .iter()
            .map(|(v4, v6)| octelium_dual_stack_network_t {
                v4: cstr(v4),
                v6: cstr(v6),
            })
            .collect();

        let cidr = octelium_dual_stack_network_t {
            v4: cstr(&self.cidr.0),
            v6: cstr(&self.cidr.1),
        };

        let dns_servers: Vec<*const c_char> = self.dns_servers.iter().map(|s| cstr(s)).collect();

        let mut gw_lists: Vec<(Vec<*const c_char>, Vec<*const c_char>)> = Vec::new();
        let mut wgs: Vec<Box<octelium_gateway_wireguard_t>> = Vec::new();
        let mut quics: Vec<Box<octelium_gateway_quicv0_t>> = Vec::new();
        let mut gws_meta = Vec::new();

        for gw in &self.gateways {
            let id = cstr(&gw.id);
            let hostname = cstr(&gw.hostname);
            let addrs: Vec<*const c_char> = gw.addresses.iter().map(|s| cstr(s)).collect();
            let cidrs: Vec<*const c_char> = gw.cidrs.iter().map(|s| cstr(s)).collect();

            let wg = gw.wireguard.as_ref().map(|(k, port)| {
                Box::new(octelium_gateway_wireguard_t {
                    public_key: cstr(k),
                    port: *port,
                    keepalive_seconds: 0,
                    use_preshared_key: gw.use_preshared_key as u8,
                })
            });

            let quic = gw.quicv0.map(|port| {
                Box::new(octelium_gateway_quicv0_t {
                    port,
                    keepalive_seconds: 0,
                })
            });

            let wg_ptr = wg
                .as_ref()
                .map(|b| &**b as *const octelium_gateway_wireguard_t)
                .unwrap_or(std::ptr::null());
            let quic_ptr = quic
                .as_ref()
                .map(|b| &**b as *const octelium_gateway_quicv0_t)
                .unwrap_or(std::ptr::null());

            if let Some(wg) = wg {
                wgs.push(wg);
            }
            if let Some(quic) = quic {
                quics.push(quic);
            }

            gws_meta.push((id, hostname, wg_ptr, quic_ptr));
            gw_lists.push((addrs, cidrs));
        }

        let gateways: Vec<octelium_gateway_t> = gws_meta
            .iter()
            .zip(gw_lists.iter())
            .map(
                |((id, hostname, wg, quic), (addrs, cidrs))| octelium_gateway_t {
                    id: *id,
                    hostname: *hostname,
                    addresses: addrs.as_ptr(),
                    addresses_len: addrs.len(),
                    cidrs: cidrs.as_ptr(),
                    cidrs_len: cidrs.len(),
                    wireguard: *wg,
                    quicv0: *quic,
                },
            )
            .collect();

        let key = self.key.unwrap_or([0u8; 32]);

        let state = octelium_connection_state_t {
            mtu: self.mtu,
            l3_mode: self.l3_mode,
            x25519_key: key.as_ptr(),
            x25519_key_len: if self.key.is_some() { 32 } else { 0 },
            wireguard_preshared_key_root: self.preshared_key_root.as_ptr(),
            wireguard_preshared_key_root_len: self.preshared_key_root.len(),
            addresses: addresses.as_ptr(),
            addresses_len: addresses.len(),
            gateways: gateways.as_ptr(),
            gateways_len: gateways.len(),
            dns_servers: dns_servers.as_ptr(),
            dns_servers_len: dns_servers.len(),
            cidr,
        };

        let prefs = octelium_preferences_t {
            tunnel_mode: self.tunnel_mode,
            implementation_mode: self.implementation_mode,
            dns_mode: self.dns_mode,
            mtu: self.pref_mtu,
            keepalive_seconds: self.keepalive_seconds,
        };

        let cfg = octelium_config_t {
            domain,
            state: &state,
            preferences: &prefs,
        };

        f(&cfg)
    }

    pub fn apply(&self, tunnel: u64) -> i32 {
        self.with_c(|cfg| unsafe { octelium_tunnel_set_config(tunnel, cfg, std::ptr::null_mut()) })
    }

    // apply_revision returns the revision of the config.
    pub fn apply_revision(&self, tunnel: u64) -> u64 {
        let mut ret = 0;
        let res = self.with_c(|cfg| unsafe { octelium_tunnel_set_config(tunnel, cfg, &mut ret) });
        assert_eq!(res, OCTELIUM_OK, "{}", get_last_error());
        ret
    }
}

pub fn get_config_spec(tunnel_mode: u32, gateways: Vec<GatewaySpec>) -> ConfigSpec {
    ConfigSpec {
        domain: "example.com".to_string(),
        tunnel_mode,
        implementation_mode: OCTELIUM_IMPLEMENTATION_MODE_DEFAULT,
        dns_mode: OCTELIUM_DNS_MODE_DEFAULT,
        l3_mode: OCTELIUM_L3_MODE_BOTH,
        mtu: 1280,
        pref_mtu: 0,
        keepalive_seconds: 0,
        key: Some([1u8; 32]),
        preshared_key_root: Vec::new(),
        addresses: vec![("10.200.0.2/32".to_string(), "fdee:200::2/128".to_string())],
        cidr: ("10.100.0.0/16".to_string(), "fdee:100::/64".to_string()),
        dns_servers: vec!["10.100.0.53".to_string()],
        gateways,
    }
}

pub fn set_network_state(tunnel: u64, is_available: bool, id: &str) -> i32 {
    let id = CString::new(id).unwrap();
    let st = octelium_network_state_t {
        is_available: is_available as u8,
        id: id.as_ptr(),
    };

    unsafe { octelium_tunnel_set_network_state(tunnel, &st) }
}

pub fn get_stats(tunnel: u64) -> octelium_stats_t {
    let mut ret = octelium_stats_t::default();
    let res = unsafe { octelium_tunnel_get_stats(tunnel, &mut ret) };
    assert_eq!(res, OCTELIUM_OK, "{}", get_last_error());
    ret
}

pub fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
