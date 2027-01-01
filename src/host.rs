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

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::oneshot;
use tracing::debug;
use zeroize::Zeroizing;

use crate::abi::*;
use crate::config::NetworkConfig;
use crate::errors::{Code, Error, Result};
use crate::platform::NetworkInfo;
use crate::tun::TunHandle;

const LOG_QUEUE_SIZE: usize = 256;
const STATE_QUEUE_SIZE: usize = 64;

thread_local! {
    static IS_CALLING: Cell<bool> = const { Cell::new(false) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum State {
    Idle = OCTELIUM_STATE_IDLE,
    Connecting = OCTELIUM_STATE_CONNECTING,
    Connected = OCTELIUM_STATE_CONNECTED,
    Reconnecting = OCTELIUM_STATE_RECONNECTING,
    Failed = OCTELIUM_STATE_FAILED,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum LogLevel {
    Debug = OCTELIUM_LOG_LEVEL_DEBUG,
    Info = OCTELIUM_LOG_LEVEL_INFO,
    Warn = OCTELIUM_LOG_LEVEL_WARN,
    Error = OCTELIUM_LOG_LEVEL_ERROR,
}

pub struct Callbacks {
    pub ctx: *mut c_void,
    pub on_event: octelium_event_fn,
    pub on_request: octelium_request_fn,
    pub protect_socket: Option<octelium_protect_socket_fn>,
    pub flow: Option<FlowCallbacks>,
}

#[derive(Clone, Copy)]
pub struct FlowCallbacks {
    pub read_packets: octelium_read_packets_fn,
    pub write_packets: octelium_write_packets_fn,
}

// The host guarantees that its callbacks and their context can be used from
// arbitrary threads.
unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}

pub enum Request {
    ApplyNetworkConfig {
        generation: u64,
        config: NetworkConfig,
    },
    GetAccessToken,
}

impl Request {
    fn get_type(&self) -> u32 {
        match self {
            Request::ApplyNetworkConfig { .. } => OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG,
            Request::GetAccessToken => OCTELIUM_REQUEST_GET_ACCESS_TOKEN,
        }
    }
}

pub enum Response {
    ApplyNetworkConfig { tun: Option<TunHandle> },
    GetAccessToken { access_token: Zeroizing<String> },
}

pub struct RawResponse {
    pub result: i32,
    pub message: String,
    pub tun_fd: i32,
    pub access_token: Result<Zeroizing<String>>,
}

enum Message {
    State {
        state: State,
        err: Option<Error>,
        revision: u64,
        created_at: i64,
    },
    Log {
        level: LogLevel,
        message: String,
        created_at: i64,
    },
    Network {
        info: Option<NetworkInfo>,
        created_at: i64,
    },
    Request {
        id: u64,
        request: Request,
    },
}

struct Queue {
    mu: Mutex<QueueInner>,
    cond: Condvar,
}

struct QueueInner {
    msgs: VecDeque<Message>,
    logs: usize,
    states: usize,
    is_closed: bool,
}

impl QueueInner {
    fn push(&mut self, msg: Message) {
        match msg {
            Message::Log { .. } if self.logs >= LOG_QUEUE_SIZE => return,
            Message::Log { .. } => self.logs += 1,
            Message::State { .. } if self.states >= STATE_QUEUE_SIZE => {
                // Only the current state matters to a host that lags behind.
                if let Some(cur) = self
                    .msgs
                    .iter_mut()
                    .rev()
                    .find(|m| matches!(m, Message::State { .. }))
                {
                    *cur = msg;
                }
                return;
            }
            Message::State { .. } => self.states += 1,
            Message::Network { .. } => self.msgs.retain(|m| !matches!(m, Message::Network { .. })),
            Message::Request { .. } => {}
        }

        self.msgs.push_back(msg);
    }

    fn pop(&mut self) -> Option<Message> {
        let ret = self.msgs.pop_front()?;

        match ret {
            Message::Log { .. } => self.logs -= 1,
            Message::State { .. } => self.states -= 1,
            Message::Network { .. } | Message::Request { .. } => {}
        }

        Some(ret)
    }
}

struct PendingRequest {
    typ: u32,
    tx: oneshot::Sender<Result<Response>>,
}

pub struct Host {
    cb: Callbacks,
    log_level: LogLevel,
    queue: Arc<Queue>,
    is_closed: AtomicBool,
    next_request_id: AtomicU64,
    requests: Mutex<HashMap<u64, PendingRequest>>,
    dispatcher: Mutex<Option<JoinHandle<()>>>,
    dispatcher_id: Mutex<Option<ThreadId>>,
    // Calling is held while a callback is being called from any thread other than
    // that of the dispatcher.
    calling: RwLock<()>,
}

impl Host {
    pub fn new(cb: Callbacks, log_level: LogLevel) -> Result<Arc<Host>> {
        let queue = Arc::new(Queue {
            mu: Mutex::new(QueueInner {
                msgs: VecDeque::new(),
                logs: 0,
                states: 0,
                is_closed: false,
            }),
            cond: Condvar::new(),
        });

        let ret = Arc::new(Host {
            cb,
            log_level,
            queue: queue.clone(),
            is_closed: AtomicBool::new(false),
            next_request_id: AtomicU64::new(0),
            requests: Mutex::new(HashMap::new()),
            dispatcher: Mutex::new(None),
            dispatcher_id: Mutex::new(None),
            calling: RwLock::new(()),
        });

        let host = Arc::downgrade(&ret);
        let handle = thread::Builder::new()
            .name("octelium-host".to_string())
            .spawn(move || run_dispatcher(queue, host))
            .map_err(|e| Error::internal(format!("Could not start the host dispatcher: {e}")))?;

        *lock(&ret.dispatcher_id) = Some(handle.thread().id());
        *lock(&ret.dispatcher) = Some(handle);

        Ok(ret)
    }

    pub fn get_log_level(&self) -> LogLevel {
        self.log_level
    }

    pub fn send_state(&self, state: State, err: Option<Error>, revision: u64) {
        self.push(Message::State {
            state,
            err,
            revision,
            created_at: now_unix_ms(),
        });
    }

    pub fn send_log(&self, level: LogLevel, message: String) {
        self.push(Message::Log {
            level,
            message,
            created_at: now_unix_ms(),
        });
    }

    pub fn send_network(&self, info: Option<NetworkInfo>) {
        self.push(Message::Network {
            info,
            created_at: now_unix_ms(),
        });
    }

    fn push(&self, msg: Message) {
        let mut inner = lock(&self.queue.mu);
        if inner.is_closed {
            return;
        }

        inner.push(msg);
        self.queue.cond.notify_one();
    }

    pub fn protect_socket(&self, sock: isize) -> Result<()> {
        let Some(protect_socket) = self.cb.protect_socket else {
            return Ok(());
        };

        let ret = self.call(|ctx| unsafe { protect_socket(ctx, sock) })?;
        if ret != 0 {
            return Err(Error::platform(format!(
                "The host could not protect the socket: {ret}"
            )));
        }

        Ok(())
    }

    pub fn has_flow(&self) -> bool {
        self.cb.flow.is_some()
    }

    pub fn read_packets(&self) -> Result<()> {
        let Some(flow) = self.cb.flow else {
            return Err(Error::unsupported("The host has no packet flow"));
        };

        self.call(|ctx| unsafe { (flow.read_packets)(ctx) })
    }

    pub fn write_packets(&self, pkts: &[octelium_packet_t]) -> Result<()> {
        let Some(flow) = self.cb.flow else {
            return Err(Error::unsupported("The host has no packet flow"));
        };

        self.call(|ctx| unsafe { (flow.write_packets)(ctx, pkts.as_ptr(), pkts.len()) })
    }

    fn call<T>(&self, f: impl FnOnce(*mut c_void) -> T) -> Result<T> {
        let _guard = self.calling.read().unwrap_or_else(|e| e.into_inner());

        if self.is_closed.load(Ordering::Acquire) {
            return Err(Error::invalid_state("The tunnel is closed"));
        }

        IS_CALLING.set(true);
        let ret = f(self.cb.ctx);
        IS_CALLING.set(false);

        Ok(ret)
    }

    pub async fn do_request(&self, request: Request, timeout: Duration) -> Result<Response> {
        if self.is_closed.load(Ordering::Acquire) {
            return Err(Error::invalid_state("The tunnel is closed"));
        }

        let id = self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();

        lock(&self.requests).insert(
            id,
            PendingRequest {
                typ: request.get_type(),
                tx,
            },
        );

        let _guard = RequestGuard { host: self, id };

        self.push(Message::Request { id, request });

        match tokio::time::timeout(timeout, rx).await {
            Err(_) => Err(Error::new(
                Code::Timeout,
                "Timed out waiting for the host to complete the request",
            )),
            Ok(Err(_)) => Err(Error::invalid_state("The request was abandoned")),
            Ok(Ok(ret)) => ret,
        }
    }

    pub fn complete_request(&self, id: u64, resp: RawResponse) -> Result<()> {
        let Some(pending) = lock(&self.requests).remove(&id) else {
            return Err(Error::not_found(format!("Unknown request: {id}")));
        };

        if resp.result != OCTELIUM_OK {
            let message = if resp.message.is_empty() {
                "The host could not complete the request".to_string()
            } else {
                resp.message
            };

            let _ = pending
                .tx
                .send(Err(Error::new(Code::from_i32(resp.result), message)));
            return Ok(());
        }

        let (ret, result) = match pending.typ {
            OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG => {
                let tun = if self.has_flow() {
                    Ok(None)
                } else {
                    get_tun_handle(resp.tun_fd).map(Some)
                };

                match tun {
                    Ok(tun) => (Ok(Response::ApplyNetworkConfig { tun }), Ok(())),
                    Err(err) => (Err(Error::platform(err.message())), Err(err)),
                }
            }
            _ => match resp.access_token.and_then(|access_token| {
                if access_token.is_empty() {
                    return Err(Error::invalid_argument("The access token is not set"));
                }
                Ok(access_token)
            }) {
                Ok(access_token) => (Ok(Response::GetAccessToken { access_token }), Ok(())),
                Err(err) => (Err(Error::platform(err.message())), Err(err)),
            },
        };

        if pending.tx.send(ret).is_err() {
            return Err(Error::not_found(format!("Unknown request: {id}")));
        }

        result
    }

    pub fn is_callback(&self) -> bool {
        IS_CALLING.get() || *lock(&self.dispatcher_id) == Some(thread::current().id())
    }

    pub fn close(&self) {
        if self.is_closed.swap(true, Ordering::AcqRel) {
            return;
        }

        {
            let mut inner = lock(&self.queue.mu);
            inner.is_closed = true;
            inner.msgs.clear();
            self.queue.cond.notify_all();
        }

        lock(&self.requests).clear();

        // The callbacks that are currently being called must not outlive the
        // host.
        if !IS_CALLING.get() {
            drop(self.calling.write().unwrap_or_else(|e| e.into_inner()));
        }

        let handle = lock(&self.dispatcher).take();
        let dispatcher_id = *lock(&self.dispatcher_id);

        if let Some(handle) = handle {
            if dispatcher_id == Some(thread::current().id()) {
                debug!(
                    "The tunnel is freed from within a callback. Not waiting for the dispatcher"
                );
                return;
            }

            let _ = handle.join();
        }
    }

    fn dispatch(&self, msg: Message) {
        match msg {
            Message::State {
                state,
                err,
                revision,
                created_at,
            } => {
                let message = err.as_ref().map(|e| to_cstring(e.message()));
                let ev = octelium_event_t {
                    typ: OCTELIUM_EVENT_STATE,
                    state: state as u32,
                    error: err.as_ref().map(|e| e.code() as i32).unwrap_or(OCTELIUM_OK),
                    log_level: 0,
                    created_at,
                    revision,
                    message: message
                        .as_ref()
                        .map(|m| m.as_ptr())
                        .unwrap_or(std::ptr::null()),
                    network_info: std::ptr::null(),
                };

                unsafe { (self.cb.on_event)(self.cb.ctx, &ev) };
            }
            Message::Log {
                level,
                message,
                created_at,
            } => {
                let message = to_cstring(&message);
                let ev = octelium_event_t {
                    typ: OCTELIUM_EVENT_LOG,
                    state: 0,
                    error: OCTELIUM_OK,
                    log_level: level as u32,
                    created_at,
                    revision: 0,
                    message: message.as_ptr(),
                    network_info: std::ptr::null(),
                };

                unsafe { (self.cb.on_event)(self.cb.ctx, &ev) };
            }
            Message::Network { info, created_at } => {
                let device_name = info.as_ref().map(|info| to_cstring(&info.device_name));
                let info = info.as_ref().zip(device_name.as_ref()).map(|(info, name)| {
                    octelium_network_info_t {
                        device_name: name.as_ptr(),
                        implementation_mode: info.implementation_mode as u32,
                        mtu: info.mtu,
                        is_dns_configured: info.is_dns_configured as u8,
                    }
                });
                let ev = octelium_event_t {
                    typ: OCTELIUM_EVENT_NETWORK,
                    state: 0,
                    error: OCTELIUM_OK,
                    log_level: 0,
                    created_at,
                    revision: 0,
                    message: std::ptr::null(),
                    network_info: info
                        .as_ref()
                        .map_or(std::ptr::null(), |info| info as *const _),
                };

                unsafe { (self.cb.on_event)(self.cb.ctx, &ev) };
            }
            // The request has already been abandoned.
            Message::Request { id, .. } if !lock(&self.requests).contains_key(&id) => {}
            Message::Request { id, request } => match request {
                Request::ApplyNetworkConfig { generation, config } => {
                    let c = CNetworkConfig::new(generation, &config);
                    let req = octelium_request_t {
                        typ: OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG,
                        network_config: &c.cfg,
                    };

                    unsafe { (self.cb.on_request)(self.cb.ctx, id, &req) };
                }
                Request::GetAccessToken => {
                    let req = octelium_request_t {
                        typ: OCTELIUM_REQUEST_GET_ACCESS_TOKEN,
                        network_config: std::ptr::null(),
                    };

                    unsafe { (self.cb.on_request)(self.cb.ctx, id, &req) };
                }
            },
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.close();
    }
}

struct RequestGuard<'a> {
    host: &'a Host,
    id: u64,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        lock(&self.host.requests).remove(&self.id);
        lock(&self.host.queue.mu)
            .msgs
            .retain(|m| !matches!(m, Message::Request { id, .. } if *id == self.id));
    }
}

fn run_dispatcher(queue: Arc<Queue>, host: std::sync::Weak<Host>) {
    loop {
        let msg = {
            let mut inner = lock(&queue.mu);
            loop {
                if inner.is_closed {
                    return;
                }

                if let Some(msg) = inner.pop() {
                    break msg;
                }

                inner = queue.cond.wait(inner).unwrap_or_else(|e| e.into_inner());
            }
        };

        let Some(host) = host.upgrade() else {
            return;
        };

        if host.is_closed.load(Ordering::Acquire) {
            return;
        }

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| host.dispatch(msg)));
    }
}

#[cfg(unix)]
fn get_tun_handle(fd: i32) -> Result<TunHandle> {
    use std::os::fd::BorrowedFd;

    if fd < 0 {
        return Err(Error::invalid_argument(
            "The TUN file descriptor is not set",
        ));
    }

    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    fd.try_clone_to_owned().map_err(|e| {
        Error::invalid_argument(format!("Could not duplicate the TUN file descriptor: {e}"))
    })
}

#[cfg(not(unix))]
fn get_tun_handle(_fd: i32) -> Result<TunHandle> {
    Err(Error::unsupported(
        "TUN file descriptors are not supported on this OS",
    ))
}

struct CNetworkConfig {
    _strs: Vec<CString>,
    _addresses: Vec<octelium_prefix_t>,
    _routes: Vec<octelium_prefix_t>,
    _dns_strs: [Vec<*const c_char>; 3],
    _dns: Option<Box<octelium_dns_config_t>>,
    cfg: octelium_network_config_t,
}

impl CNetworkConfig {
    fn new(generation: u64, arg: &NetworkConfig) -> CNetworkConfig {
        let mut strs = Vec::new();

        let mut to_prefixes = |lst: &[ipnetwork::IpNetwork]| -> Vec<octelium_prefix_t> {
            lst.iter()
                .map(|itm| {
                    let s = to_cstring(&itm.ip().to_string());
                    let ret = octelium_prefix_t {
                        address: s.as_ptr(),
                        prefix_len: itm.prefix() as u32,
                    };
                    strs.push(s);
                    ret
                })
                .collect()
        };

        let addresses = to_prefixes(&arg.addresses);
        let routes = to_prefixes(&arg.routes);

        let mut to_ptrs = |lst: Vec<String>| -> Vec<*const c_char> {
            lst.iter()
                .map(|itm| {
                    let s = to_cstring(itm);
                    let ret = s.as_ptr();
                    strs.push(s);
                    ret
                })
                .collect()
        };

        let (dns_strs, dns) = match &arg.dns {
            None => ([Vec::new(), Vec::new(), Vec::new()], None),
            Some(dns) => {
                let dns_strs = [
                    to_ptrs(dns.servers.iter().map(|s| s.to_string()).collect()),
                    to_ptrs(dns.search_domains.clone()),
                    to_ptrs(dns.match_domains.clone()),
                ];

                let ret = Box::new(octelium_dns_config_t {
                    servers: dns_strs[0].as_ptr(),
                    servers_len: dns_strs[0].len(),
                    search_domains: dns_strs[1].as_ptr(),
                    search_domains_len: dns_strs[1].len(),
                    match_domains: dns_strs[2].as_ptr(),
                    match_domains_len: dns_strs[2].len(),
                    match_all_domains: dns.match_all_domains as u8,
                });

                (dns_strs, Some(ret))
            }
        };

        let cfg = octelium_network_config_t {
            generation,
            addresses: addresses.as_ptr(),
            addresses_len: addresses.len(),
            routes: routes.as_ptr(),
            routes_len: routes.len(),
            dns: dns
                .as_ref()
                .map(|d| &**d as *const octelium_dns_config_t)
                .unwrap_or(std::ptr::null()),
            mtu: arg.mtu,
        };

        CNetworkConfig {
            _strs: strs,
            _addresses: addresses,
            _routes: routes,
            _dns_strs: dns_strs,
            _dns: dns,
            cfg,
        }
    }
}

pub fn to_cstring(arg: &str) -> CString {
    CString::new(arg.replace('\0', "")).unwrap_or_default()
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn lock<T>(mu: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mu.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    unsafe extern "C" fn on_event(_ctx: *mut c_void, _event: *const octelium_event_t) {}

    unsafe extern "C" fn on_request(
        _ctx: *mut c_void,
        _request_id: u64,
        _request: *const octelium_request_t,
    ) {
    }

    unsafe extern "C" fn protect_socket(ctx: *mut c_void, _sock: isize) -> i32 {
        if let Some(calls) = unsafe { (ctx as *const AtomicU64).as_ref() } {
            std::thread::sleep(Duration::from_millis(100));
            calls.fetch_add(1, Ordering::SeqCst);
        }
        0
    }

    pub fn new_host() -> Arc<Host> {
        new_host_with_ctx(std::ptr::null_mut())
    }

    pub fn new_flow_host(ctx: *mut c_void, flow: FlowCallbacks) -> Arc<Host> {
        Host::new(
            Callbacks {
                ctx,
                on_event,
                on_request,
                protect_socket: None,
                flow: Some(flow),
            },
            LogLevel::Error,
        )
        .unwrap()
    }

    fn new_host_with_ctx(ctx: *mut c_void) -> Arc<Host> {
        Host::new(
            Callbacks {
                ctx,
                on_event,
                on_request,
                protect_socket: Some(protect_socket),
                flow: None,
            },
            LogLevel::Error,
        )
        .unwrap()
    }

    #[test]
    fn test_complete_abandoned_request() {
        let host = new_host();

        for is_abandoned in [false, true] {
            let (tx, mut rx) = oneshot::channel();
            lock(&host.requests).insert(
                1,
                PendingRequest {
                    typ: OCTELIUM_REQUEST_GET_ACCESS_TOKEN,
                    tx,
                },
            );
            if is_abandoned {
                rx.close();
            }

            let ret = host.complete_request(
                1,
                RawResponse {
                    result: OCTELIUM_OK,
                    message: String::new(),
                    tun_fd: -1,
                    access_token: Ok(Zeroizing::new("token".to_string())),
                },
            );
            assert_eq!(
                ret.err().map(|e| e.code()),
                is_abandoned.then_some(Code::NotFound)
            );
            assert_eq!(rx.try_recv().is_ok(), !is_abandoned);
        }
    }

    // test_close_protect_socket checks that no protect_socket call is still
    // running once the host is closed.
    #[test]
    fn test_close_protect_socket() {
        let calls = AtomicU64::new(0);
        let host = new_host_with_ctx(&calls as *const AtomicU64 as *mut c_void);

        std::thread::scope(|s| {
            s.spawn(|| host.protect_socket(1).unwrap());
            std::thread::sleep(Duration::from_millis(30));
            host.close();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        });

        assert!(host.protect_socket(1).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    unsafe extern "C" fn on_blocking_event(ctx: *mut c_void, _event: *const octelium_event_t) {
        let is_blocked = unsafe { &*(ctx as *const AtomicBool) };
        while is_blocked.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn test_abandoned_request() {
        let is_blocked = AtomicBool::new(true);
        let host = Host::new(
            Callbacks {
                ctx: &is_blocked as *const AtomicBool as *mut c_void,
                on_event: on_blocking_event,
                on_request,
                protect_socket: None,
                flow: None,
            },
            LogLevel::Error,
        )
        .unwrap();

        host.send_state(State::Connecting, None, 0);

        for _ in 0..4 {
            let err = host
                .do_request(Request::GetAccessToken, Duration::from_millis(10))
                .await
                .err()
                .unwrap();
            assert_eq!(err.code(), Code::Timeout);
        }

        let has_request = lock(&host.queue.mu)
            .msgs
            .iter()
            .any(|m| matches!(m, Message::Request { .. }));

        is_blocked.store(false, Ordering::SeqCst);
        host.close();

        assert!(!has_request);
        assert!(lock(&host.requests).is_empty());
    }

    #[tokio::test]
    async fn test_complete_request() {
        let host = new_host();

        for access_token in [
            Ok(Zeroizing::new(String::new())),
            Err(Error::invalid_argument("The access token is too long")),
        ] {
            let mut access_token = Some(access_token);
            let (ret, _) = tokio::join!(
                host.do_request(Request::GetAccessToken, Duration::from_secs(5)),
                async {
                    let id = *lock(&host.requests).keys().next().unwrap();
                    let complete = |access_token| {
                        host.complete_request(
                            id,
                            RawResponse {
                                result: OCTELIUM_OK,
                                message: String::new(),
                                tun_fd: -1,
                                access_token,
                            },
                        )
                    };

                    let err = complete(access_token.take().unwrap()).unwrap_err();
                    assert_eq!(err.code(), Code::InvalidArgument);

                    let err = complete(Ok(Zeroizing::new("token".to_string()))).unwrap_err();
                    assert_eq!(err.code(), Code::NotFound);
                }
            );
            assert_eq!(ret.err().unwrap().code(), Code::Platform);
        }
    }

    fn get_queue() -> QueueInner {
        QueueInner {
            msgs: VecDeque::new(),
            logs: 0,
            states: 0,
            is_closed: false,
        }
    }

    #[test]
    fn test_queue() {
        let mut q = get_queue();

        for i in 0..LOG_QUEUE_SIZE + 10 {
            q.push(Message::Log {
                level: LogLevel::Info,
                message: i.to_string(),
                created_at: 0,
            });
        }
        assert_eq!(q.msgs.len(), LOG_QUEUE_SIZE);

        for i in 0..STATE_QUEUE_SIZE + 10 {
            q.push(Message::State {
                state: State::Connected,
                err: None,
                revision: 0,
                created_at: i as i64,
            });
        }
        q.push(Message::Request {
            id: 1,
            request: Request::GetAccessToken,
        });
        for mtu in 1280..1290 {
            q.push(Message::Network {
                info: Some(NetworkInfo {
                    device_name: "octelium".to_string(),
                    implementation_mode: crate::config::ImplementationMode::Tun,
                    mtu,
                    is_dns_configured: false,
                }),
                created_at: 0,
            });
        }
        assert_eq!(q.msgs.len(), LOG_QUEUE_SIZE + STATE_QUEUE_SIZE + 2);

        let mut last_created_at = 0;
        let mut mtu = 0;
        while let Some(msg) = q.pop() {
            match msg {
                Message::State { created_at, .. } => last_created_at = created_at,
                Message::Network { info, .. } => mtu = info.map_or(0, |info| info.mtu),
                _ => {}
            }
        }
        assert_eq!(mtu, 1289);
        assert_eq!(last_created_at, STATE_QUEUE_SIZE as i64 + 9);
        assert_eq!((q.logs, q.states), (0, 0));
    }
}
