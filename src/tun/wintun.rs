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

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};
use windows_sys::core::GUID;

use crate::errors::{Error, Result};
use crate::host::lock;
use crate::windows::{Library, get_module_dir, has_err_code, to_wide};

const DLL_NAME: &str = "wintun.dll";
const TUNNEL_TYPE: &str = "Octelium";

const RING_CAPACITY: u32 = 8 * 1024 * 1024;

const WAIT_FAILURE_DELAY: Duration = Duration::from_millis(100);
const MAX_WAIT_FAILURES: u32 = 10;

const LOG_LEVEL_INFO: i32 = 0;
const LOG_LEVEL_WARN: i32 = 1;

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;
type LoggerFn = unsafe extern "system" fn(level: i32, timestamp: u64, message: *const u16);

static WINTUN: OnceLock<Wintun> = OnceLock::new();
static WINTUN_LOADING: Mutex<()> = Mutex::new(());

struct Wintun {
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> AdapterHandle,
    close_adapter: unsafe extern "system" fn(AdapterHandle),
    get_adapter_luid: unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle,
    end_session: unsafe extern "system" fn(SessionHandle),
    get_read_wait_event: unsafe extern "system" fn(SessionHandle) -> HANDLE,
    receive_packet: unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(SessionHandle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(SessionHandle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(SessionHandle, *const u8),
}

impl Wintun {
    fn get() -> Result<&'static Wintun> {
        if let Some(ret) = WINTUN.get() {
            return Ok(ret);
        }

        let _guard = lock(&WINTUN_LOADING);
        if let Some(ret) = WINTUN.get() {
            return Ok(ret);
        }

        let lib = load_library()
            .map_err(|e| Error::platform(format!("Could not load {DLL_NAME}: {e}")))?;
        let ret = unsafe { Wintun::new(&lib) }
            .map_err(|e| Error::platform(format!("Could not use {DLL_NAME}: {e}")))?;

        Ok(WINTUN.get_or_init(|| ret))
    }

    unsafe fn new(lib: &Library) -> io::Result<Wintun> {
        unsafe {
            let set_logger: unsafe extern "system" fn(LoggerFn) = lib.get(c"WintunSetLogger")?;
            set_logger(on_log);

            Ok(Wintun {
                create_adapter: lib.get(c"WintunCreateAdapter")?,
                close_adapter: lib.get(c"WintunCloseAdapter")?,
                get_adapter_luid: lib.get(c"WintunGetAdapterLUID")?,
                start_session: lib.get(c"WintunStartSession")?,
                end_session: lib.get(c"WintunEndSession")?,
                get_read_wait_event: lib.get(c"WintunGetReadWaitEvent")?,
                receive_packet: lib.get(c"WintunReceivePacket")?,
                release_receive_packet: lib.get(c"WintunReleaseReceivePacket")?,
                allocate_send_packet: lib.get(c"WintunAllocateSendPacket")?,
                send_packet: lib.get(c"WintunSendPacket")?,
            })
        }
    }
}

fn load_library() -> io::Result<Library> {
    let path = get_module_dir()?.join(DLL_NAME);

    match Library::load(
        &path,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
    ) {
        Ok(ret) => Ok(ret),
        Err(err) => {
            debug!("Could not load {}: {err}", path.display());
            Library::load(
                Path::new(DLL_NAME),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
    }
}

unsafe extern "system" fn on_log(level: i32, _timestamp: u64, message: *const u16) {
    if message.is_null() {
        return;
    }

    let message = unsafe {
        let len = (0..).take_while(|i| *message.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(message, len))
    };

    match level {
        LOG_LEVEL_INFO => debug!("Wintun: {message}"),
        LOG_LEVEL_WARN => warn!("Wintun: {message}"),
        _ => warn!("Wintun error: {message}"),
    }
}

struct Adapter {
    handle: AdapterHandle,
    wintun: &'static Wintun,
}

unsafe impl Send for Adapter {}
unsafe impl Sync for Adapter {}

impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe { (self.wintun.close_adapter)(self.handle) };
    }
}

pub struct TunHandle {
    session: SessionHandle,
    adapter: Adapter,
}

unsafe impl Send for TunHandle {}
unsafe impl Sync for TunHandle {}

impl TunHandle {
    pub fn create(name: &str, guid: &GUID) -> Result<TunHandle> {
        let wintun = Wintun::get()?;

        let handle = unsafe {
            (wintun.create_adapter)(to_wide(name).as_ptr(), to_wide(TUNNEL_TYPE).as_ptr(), guid)
        };
        if handle.is_null() {
            return Err(Error::platform(format!(
                "Could not create the TUN adapter: {name}: {}",
                io::Error::last_os_error()
            )));
        }

        let adapter = Adapter { handle, wintun };

        let session = unsafe { (wintun.start_session)(adapter.handle, RING_CAPACITY) };
        if session.is_null() {
            return Err(Error::platform(format!(
                "Could not start the session of the TUN adapter: {name}: {}",
                io::Error::last_os_error()
            )));
        }

        Ok(TunHandle { session, adapter })
    }

    pub fn get_luid(&self) -> NET_LUID_LH {
        let mut ret = NET_LUID_LH::default();
        unsafe { (self.adapter.wintun.get_adapter_luid)(self.adapter.handle, &mut ret) };

        ret
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        unsafe { (self.adapter.wintun.end_session)(self.session) };
    }
}

pub struct OSTun {
    waiter: Waiter,
    handle: TunHandle,
}

impl OSTun {
    pub fn new(handle: TunHandle) -> Result<OSTun> {
        let event = unsafe { (handle.adapter.wintun.get_read_wait_event)(handle.session) };

        Ok(OSTun {
            waiter: Waiter::new(event)
                .map_err(|e| Error::platform(format!("Could not wait for the TUN device: {e}")))?,
            handle,
        })
    }

    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let wintun = self.handle.adapter.wintun;

        loop {
            let mut len = 0u32;
            let pkt = unsafe { (wintun.receive_packet)(self.handle.session, &mut len) };
            if pkt.is_null() {
                let err = io::Error::last_os_error();
                if has_err_code(&err, &[ERROR_NO_MORE_ITEMS]) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                return Err(err);
            }

            let len = len as usize;
            let is_valid = len > 0 && len <= buf.len();
            unsafe {
                if is_valid {
                    std::ptr::copy_nonoverlapping(pkt, buf.as_mut_ptr(), len);
                }
                (wintun.release_receive_packet)(self.handle.session, pkt);
            }

            if is_valid {
                return Ok(len);
            }

            debug!("Dropping a packet of an invalid size: {len}");
        }
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.try_read(buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                ret => return ret,
            }

            self.waiter.wait().await?;
        }
    }

    pub async fn write(&self, pkt: &[u8]) -> io::Result<()> {
        if pkt.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }

        let wintun = self.handle.adapter.wintun;

        let dst = unsafe { (wintun.allocate_send_packet)(self.handle.session, pkt.len() as u32) };
        if dst.is_null() {
            let err = io::Error::last_os_error();
            if has_err_code(&err, &[ERROR_BUFFER_OVERFLOW]) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            return Err(err);
        }

        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
            (wintun.send_packet)(self.handle.session, dst);
        }

        Ok(())
    }
}

pub fn is_closed_err(err: &io::Error) -> bool {
    has_err_code(err, &[ERROR_HANDLE_EOF])
}

struct Waiter {
    state: Arc<WaiterState>,
    thread: Option<JoinHandle<()>>,
}

struct WaiterState {
    event: HANDLE,
    close_event: OwnedHandle,
    is_armed: AtomicBool,
    is_closed: AtomicBool,
    is_failed: AtomicBool,
    notify: Notify,
}

unsafe impl Send for WaiterState {}
unsafe impl Sync for WaiterState {}

impl WaiterState {
    fn run(&self) {
        let events = [self.close_event.as_raw_handle(), self.event];
        let mut failures = 0;

        loop {
            while !self.is_armed.swap(false, Ordering::AcqRel) {
                if self.is_closed.load(Ordering::Acquire) {
                    return;
                }
                thread::park();
            }

            let ret = unsafe {
                WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, INFINITE)
            };
            match ret.wrapping_sub(WAIT_OBJECT_0) {
                0 => return,
                1 => failures = 0,
                _ => {
                    debug!(
                        "Could not wait for the TUN device: {}",
                        io::Error::last_os_error()
                    );

                    failures += 1;
                    if failures >= MAX_WAIT_FAILURES {
                        self.is_failed.store(true, Ordering::Release);
                        self.notify.notify_one();
                        return;
                    }
                    thread::sleep(WAIT_FAILURE_DELAY);
                }
            }

            self.notify.notify_one();
        }
    }
}

impl Waiter {
    fn new(event: HANDLE) -> io::Result<Waiter> {
        let state = Arc::new(WaiterState {
            event,
            close_event: new_event()?,
            is_armed: AtomicBool::new(false),
            is_closed: AtomicBool::new(false),
            is_failed: AtomicBool::new(false),
            notify: Notify::new(),
        });

        let thread = thread::Builder::new()
            .name("octelium-tun".to_string())
            .spawn({
                let state = state.clone();
                move || state.run()
            })?;

        Ok(Waiter {
            state,
            thread: Some(thread),
        })
    }

    async fn wait(&self) -> io::Result<()> {
        if !self.state.is_failed.load(Ordering::Acquire) {
            self.state.is_armed.store(true, Ordering::Release);
            self.unpark();
            self.state.notify.notified().await;
        }

        if self.state.is_failed.load(Ordering::Acquire) {
            return Err(io::Error::other("Could not wait for the TUN device"));
        }

        Ok(())
    }

    fn unpark(&self) {
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        self.state.is_closed.store(true, Ordering::Release);
        unsafe { SetEvent(self.state.close_event.as_raw_handle()) };
        self.unpark();

        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn new_event() -> io::Result<OwnedHandle> {
    let ret = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if ret.is_null() {
        return Err(io::Error::last_os_error());
    }

    Ok(unsafe { OwnedHandle::from_raw_handle(ret) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_waiter() {
        const TIMEOUT: Duration = Duration::from_secs(5);

        let event = new_event().unwrap();
        let waiter = Waiter::new(event.as_raw_handle()).unwrap();

        for _ in 0..100 {
            unsafe { SetEvent(event.as_raw_handle()) };
            tokio::time::timeout(TIMEOUT, waiter.wait())
                .await
                .unwrap()
                .unwrap();
        }

        while tokio::time::timeout(Duration::from_millis(50), waiter.wait())
            .await
            .is_ok()
        {}

        unsafe { SetEvent(event.as_raw_handle()) };
        tokio::time::timeout(TIMEOUT, waiter.wait())
            .await
            .unwrap()
            .unwrap();

        drop(waiter);
        drop(Waiter::new(event.as_raw_handle()).unwrap());
    }

    #[tokio::test]
    async fn test_waiter_failure() {
        const TIMEOUT: Duration = Duration::from_secs(10);

        let waiter = Waiter::new(std::ptr::null_mut()).unwrap();

        let is_failed =
            tokio::time::timeout(TIMEOUT, async { while waiter.wait().await.is_ok() {} })
                .await
                .is_ok();
        assert!(is_failed);
        assert!(waiter.wait().await.is_err());
    }

    #[test]
    fn test_is_closed_err() {
        for (err, ret) in [
            (ERROR_HANDLE_EOF, true),
            (ERROR_BUFFER_OVERFLOW, false),
            (ERROR_NO_MORE_ITEMS, false),
        ] {
            assert_eq!(
                is_closed_err(&io::Error::from_raw_os_error(err as i32)),
                ret,
                "{err}"
            );
        }
        assert!(!is_closed_err(&io::ErrorKind::WouldBlock.into()));
    }
}
