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

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::abi::*;
use crate::config::*;
use crate::errors::{Error, Result};
use crate::handles::Handles;
use crate::host::{Callbacks, FlowCallbacks, LogLevel, RawResponse, to_cstring};
use crate::platform::{DEFAULT_DEVICE_NAME, PlatformMode, cleanup};
use crate::quicv0::{MAX_ACCESS_TOKEN_LEN, TLSOpts};
use crate::tunnel::{Opts, Tunnel};

const MAX_STRING_LEN: usize = 4096;
const MAX_ROOT_CERTS_LEN: usize = 1024 * 1024;
const MAX_DEVICE_NAME_LEN: usize = 15;
const KEY_LEN: usize = 32;
const MAX_PACKETS: usize = 65536;

static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

static TUNNELS: Handles<Arc<Tunnel>> = Handles::new();

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_last_error(msg: &str) {
    LAST_ERROR.with(|e| *e.borrow_mut() = to_cstring(msg));
}

fn get_panic_err(p: Box<dyn std::any::Any + Send>) -> Error {
    let msg = if let Some(s) = p.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown".to_string()
    };

    Error::internal(format!("liboctelium panic: {msg}"))
}

fn do_call(f: impl FnOnce() -> Result<()>) -> i32 {
    let res = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(p) => Err(get_panic_err(p)),
    };

    match res {
        Ok(()) => {
            set_last_error("");
            OCTELIUM_OK
        }
        Err(err) => {
            set_last_error(err.message());
            err.code() as i32
        }
    }
}

fn get_tunnel(tunnel: u64) -> Result<Arc<Tunnel>> {
    TUNNELS
        .get(tunnel)
        .ok_or_else(|| Error::not_found(format!("Unknown tunnel: {tunnel}")))
}

unsafe fn get_str(ptr: *const c_char, max_len: usize, name: &str) -> Result<String> {
    if ptr.is_null() {
        return Ok(String::new());
    }

    let mut n = 0;
    while unsafe { *ptr.add(n) } != 0 {
        n += 1;
        if n > max_len {
            return Err(Error::invalid_argument(format!("The {name} is too long")));
        }
    }

    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), n) };

    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::invalid_argument(format!("The {name} is not valid UTF-8")))
}

unsafe fn get_message(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }

    let n = (0..MAX_STRING_LEN)
        .find(|n| unsafe { *ptr.add(*n) } == 0)
        .unwrap_or(MAX_STRING_LEN);

    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), n) };

    String::from_utf8_lossy(bytes).into_owned()
}

unsafe fn get_slice<'a, T>(
    ptr: *const T,
    len: usize,
    max_len: usize,
    name: &str,
) -> Result<&'a [T]> {
    if len == 0 {
        return Ok(&[]);
    }

    if ptr.is_null() {
        return Err(Error::invalid_argument(format!(
            "The {name} list is NULL while its length is {len}"
        )));
    }

    if len > max_len {
        return Err(Error::invalid_argument(format!("Too many {name}: {len}")));
    }

    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn get_str_list(
    ptr: *const *const c_char,
    len: usize,
    max_len: usize,
    name: &str,
) -> Result<Vec<String>> {
    unsafe { get_slice(ptr, len, max_len, name)? }
        .iter()
        .map(|s| unsafe { get_str(*s, MAX_STRING_LEN, name) })
        .collect()
}

fn get_log_level(arg: u32) -> Result<LogLevel> {
    match arg {
        OCTELIUM_LOG_LEVEL_UNSPECIFIED | OCTELIUM_LOG_LEVEL_INFO => Ok(LogLevel::Info),
        OCTELIUM_LOG_LEVEL_DEBUG => Ok(LogLevel::Debug),
        OCTELIUM_LOG_LEVEL_WARN => Ok(LogLevel::Warn),
        OCTELIUM_LOG_LEVEL_ERROR => Ok(LogLevel::Error),
        _ => Err(Error::invalid_argument(format!(
            "Unsupported log level: {arg}"
        ))),
    }
}

fn validate_device_name(arg: &str) -> Result<String> {
    if arg.is_empty() {
        return Ok(DEFAULT_DEVICE_NAME.to_string());
    }

    if arg.len() > MAX_DEVICE_NAME_LEN
        || !arg
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'%')
    {
        return Err(Error::invalid_argument(format!(
            "Invalid device name: {arg}"
        )));
    }

    Ok(arg.to_string())
}

unsafe fn get_opts(opts: *const octelium_tunnel_opts_t) -> Result<(Callbacks, Opts)> {
    if opts.is_null() {
        return Err(Error::invalid_argument("The opts are not set"));
    }

    let opts = unsafe { &*opts };

    let (Some(on_event), Some(on_request)) = (opts.on_event, opts.on_request) else {
        return Err(Error::invalid_argument(
            "The on_event and on_request callbacks must be set",
        ));
    };

    let platform = match opts.platform {
        OCTELIUM_PLATFORM_HOST => PlatformMode::Host,
        OCTELIUM_PLATFORM_NATIVE => PlatformMode::Native,
        _ => {
            return Err(Error::invalid_argument(format!(
                "Unsupported platform: {}",
                opts.platform
            )));
        }
    };

    let flow = match (opts.read_packets, opts.write_packets) {
        (None, None) if cfg!(windows) && platform == PlatformMode::Host => {
            return Err(Error::invalid_argument(
                "The read_packets and write_packets callbacks must be set in the HOST platform mode on Windows",
            ));
        }
        (None, None) => None,
        (Some(read_packets), Some(write_packets)) if platform == PlatformMode::Host => {
            Some(FlowCallbacks {
                read_packets,
                write_packets,
            })
        }
        (Some(_), Some(_)) => {
            return Err(Error::invalid_argument(
                "The read_packets and write_packets callbacks are only supported in the HOST platform mode",
            ));
        }
        _ => {
            return Err(Error::invalid_argument(
                "The read_packets and write_packets callbacks must be set together",
            ));
        }
    };

    let device_name = unsafe { get_str(opts.device_name, MAX_DEVICE_NAME_LEN, "device name")? };
    let device_name = validate_device_name(&device_name)?;

    Ok((
        Callbacks {
            ctx: opts.ctx,
            on_event,
            on_request,
            protect_socket: opts.protect_socket,
            flow,
        },
        Opts {
            platform,
            device_name,
            log_level: get_log_level(opts.log_level)?,
            tls: TLSOpts {
                is_insecure: opts.insecure_tls != 0,
                root_certs: unsafe { get_str(opts.root_certs, MAX_ROOT_CERTS_LEN, "root certs")? }
                    .into_bytes(),
            },
        },
    ))
}

unsafe fn get_key(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>> {
    if len == 0 {
        return Ok(None);
    }

    if len != KEY_LEN {
        return Err(Error::invalid_argument(format!(
            "The {name} must be {KEY_LEN} bytes"
        )));
    }

    let mut ret = Zeroizing::new([0u8; KEY_LEN]);
    ret.copy_from_slice(unsafe { get_slice(ptr, len, KEY_LEN, name)? });

    Ok(Some(ret))
}

unsafe fn get_dual_stack(
    arg: &octelium_dual_stack_network_t,
    name: &str,
) -> Result<Vec<ipnetwork::IpNetwork>> {
    let mut ret = Vec::new();

    let v4 = unsafe { get_str(arg.v4, MAX_STRING_LEN, name)? };
    if let Some(prefix) = parse_dual_stack_prefix(&v4, false)? {
        ret.push(prefix);
    }

    let v6 = unsafe { get_str(arg.v6, MAX_STRING_LEN, name)? };
    if let Some(prefix) = parse_dual_stack_prefix(&v6, true)? {
        ret.push(prefix);
    }

    Ok(ret)
}

unsafe fn get_gateway(arg: &octelium_gateway_t) -> Result<Gateway> {
    let id = unsafe { get_str(arg.id, MAX_ID_LEN, "Gateway ID")? };
    if id.is_empty() {
        return Err(Error::invalid_argument("The Gateway ID is not set"));
    }

    let hostname = unsafe { get_str(arg.hostname, MAX_STRING_LEN, "Gateway hostname")? };
    let hostname = validate_hostname(&hostname)?;

    let addresses = unsafe {
        get_str_list(
            arg.addresses,
            arg.addresses_len,
            MAX_GATEWAY_ADDRESSES,
            "Gateway addresses",
        )?
    }
    .iter()
    .map(|s| parse_ip(s))
    .collect::<Result<Vec<_>>>()?;

    let cidrs =
        unsafe { get_str_list(arg.cidrs, arg.cidrs_len, MAX_GATEWAY_CIDRS, "Gateway CIDRs")? }
            .iter()
            .map(|s| parse_prefix(s).map(|p| get_masked(&p)))
            .collect::<Result<Vec<_>>>()?;

    let wireguard = match unsafe { arg.wireguard.as_ref() } {
        None => None,
        Some(wg) => {
            let public_key =
                unsafe { get_str(wg.public_key, MAX_STRING_LEN, "Gateway public key")? };

            Some(GatewayWireGuard {
                public_key: parse_wireguard_key(&public_key)?,
                port: parse_port(wg.port)?,
                keepalive_seconds: parse_keepalive_seconds(wg.keepalive_seconds)?,
                use_preshared_key: wg.use_preshared_key != 0,
            })
        }
    };

    let quicv0 = match unsafe { arg.quicv0.as_ref() } {
        None => None,
        Some(q) => Some(GatewayQUICV0 {
            port: parse_port(q.port)?,
            keepalive_seconds: parse_keepalive_seconds(q.keepalive_seconds)?,
        }),
    };

    Ok(Gateway {
        id,
        hostname,
        addresses,
        cidrs,
        wireguard,
        quicv0,
    })
}

unsafe fn get_config(cfg: *const octelium_config_t) -> Result<Config> {
    if cfg.is_null() {
        return Err(Error::invalid_argument("The config is not set"));
    }

    let cfg = unsafe { &*cfg };

    let domain = unsafe { get_str(cfg.domain, MAX_STRING_LEN, "domain")? };
    let domain = canonicalize_domain(&domain)?;

    let Some(state) = (unsafe { cfg.state.as_ref() }) else {
        return Err(Error::invalid_argument("The Connection state is not set"));
    };

    let prefs = unsafe { cfg.preferences.as_ref() }
        .copied()
        .unwrap_or(octelium_preferences_t {
            tunnel_mode: OCTELIUM_TUNNEL_MODE_WIREGUARD,
            implementation_mode: OCTELIUM_IMPLEMENTATION_MODE_DEFAULT,
            dns_mode: OCTELIUM_DNS_MODE_DEFAULT,
            mtu: 0,
            keepalive_seconds: 0,
        });

    let tunnel_mode = match prefs.tunnel_mode {
        OCTELIUM_TUNNEL_MODE_WIREGUARD => TunnelMode::WireGuard,
        OCTELIUM_TUNNEL_MODE_QUICV0 => TunnelMode::QUICV0,
        _ => {
            return Err(Error::invalid_argument(format!(
                "Unsupported tunnelMode: {}",
                prefs.tunnel_mode
            )));
        }
    };

    let implementation_mode = match prefs.implementation_mode {
        OCTELIUM_IMPLEMENTATION_MODE_DEFAULT => ImplementationMode::Default,
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL => ImplementationMode::Kernel,
        OCTELIUM_IMPLEMENTATION_MODE_TUN => ImplementationMode::Tun,
        _ => {
            return Err(Error::invalid_argument(format!(
                "Unsupported implementationMode: {}",
                prefs.implementation_mode
            )));
        }
    };

    let dns_mode = match prefs.dns_mode {
        OCTELIUM_DNS_MODE_DEFAULT => DNSMode::Default,
        OCTELIUM_DNS_MODE_DISABLED => DNSMode::Disabled,
        OCTELIUM_DNS_MODE_FULL => DNSMode::Full,
        _ => {
            return Err(Error::invalid_argument(format!(
                "Unsupported DNS mode: {}",
                prefs.dns_mode
            )));
        }
    };

    let l3_mode = match state.l3_mode {
        OCTELIUM_L3_MODE_BOTH => L3Mode::Both,
        OCTELIUM_L3_MODE_V4 => L3Mode::V4,
        OCTELIUM_L3_MODE_V6 => L3Mode::V6,
        _ => {
            return Err(Error::invalid_argument(format!(
                "Unsupported l3Mode: {}",
                state.l3_mode
            )));
        }
    };

    let private_key = unsafe { get_key(state.x25519_key, state.x25519_key_len, "X25519 key")? };
    let preshared_key_root = unsafe {
        get_key(
            state.wireguard_preshared_key_root,
            state.wireguard_preshared_key_root_len,
            "WireGuard preshared key root",
        )?
    };

    if tunnel_mode == TunnelMode::WireGuard && private_key.is_none() {
        return Err(Error::invalid_argument(
            "The WireGuard private key is not set",
        ));
    }

    let mut addresses = Vec::new();
    for addr in unsafe {
        get_slice(
            state.addresses,
            state.addresses_len,
            MAX_ADDRESSES,
            "addresses",
        )?
    } {
        addresses.extend(unsafe { get_dual_stack(addr, "address")? });
    }

    let cidrs = unsafe { get_dual_stack(&state.cidr, "CIDR")? };

    let dns_servers = unsafe {
        get_str_list(
            state.dns_servers,
            state.dns_servers_len,
            MAX_DNS_SERVERS,
            "DNS servers",
        )?
    }
    .iter()
    .map(|s| parse_ip(s))
    .collect::<Result<Vec<_>>>()?;

    let mut ids = HashSet::new();
    let mut gateways = Vec::new();
    for gw in unsafe { get_slice(state.gateways, state.gateways_len, MAX_GATEWAYS, "Gateways")? } {
        let gw = unsafe { get_gateway(gw)? };
        if !ids.insert(gw.id.clone()) {
            return Err(Error::invalid_argument(format!(
                "Duplicate Gateway: {}",
                gw.id
            )));
        }
        gateways.push(gw);
    }

    Ok(Config {
        revision: 0,
        domain,
        tunnel_mode,
        implementation_mode,
        dns_mode,
        l3_mode,
        mtu: parse_mtu(state.mtu, MAX_CONNECTION_MTU)?,
        pref_mtu: parse_mtu(prefs.mtu, MAX_MTU)?,
        keepalive: parse_keepalive(prefs.keepalive_seconds)?,
        private_key,
        preshared_key_root,
        addresses,
        cidrs,
        gateways,
        dns_servers,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn octelium_abi_version() -> u32 {
    OCTELIUM_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn octelium_version() -> *const c_char {
    VERSION.as_ptr() as *const c_char
}

#[unsafe(no_mangle)]
pub extern "C" fn octelium_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// # Safety
///
/// The pointers must be either NULL or valid as documented in octelium.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_new(
    abi_version: u32,
    opts: *const octelium_tunnel_opts_t,
    tunnel: *mut u64,
) -> i32 {
    do_call(|| {
        if tunnel.is_null() {
            return Err(Error::invalid_argument("The tunnel is not set"));
        }

        unsafe { *tunnel = 0 };

        if abi_version >> 16 != OCTELIUM_ABI_VERSION_MAJOR || abi_version > OCTELIUM_ABI_VERSION {
            return Err(Error::unsupported(format!(
                "Incompatible ABI version: {}.{}. liboctelium implements {}.{}",
                abi_version >> 16,
                abi_version & 0xffff,
                OCTELIUM_ABI_VERSION_MAJOR,
                OCTELIUM_ABI_VERSION_MINOR
            )));
        }

        let (cb, opts) = unsafe { get_opts(opts)? };

        let t = Tunnel::new(cb, opts)?;

        unsafe { *tunnel = TUNNELS.add(t) };

        Ok(())
    })
}

/// # Safety
///
/// The pointers must be either NULL or valid as documented in octelium.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_set_config(
    tunnel: u64,
    config: *const octelium_config_t,
    revision: *mut u64,
) -> i32 {
    do_call(|| {
        let t = get_tunnel(tunnel)?;
        let cfg = unsafe { get_config(config)? };

        let ret = t.set_config(cfg)?;
        if let Some(revision) = unsafe { revision.as_mut() } {
            *revision = ret;
        }

        Ok(())
    })
}

/// # Safety
///
/// The state must be either NULL or valid as documented in octelium.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_set_network_state(
    tunnel: u64,
    state: *const octelium_network_state_t,
) -> i32 {
    do_call(|| {
        let t = get_tunnel(tunnel)?;

        let Some(state) = (unsafe { state.as_ref() }) else {
            return Err(Error::invalid_argument("The network state is not set"));
        };

        let id = unsafe { get_str(state.id, MAX_STRING_LEN, "network ID")? };

        t.set_network_state(state.is_available != 0, id)
    })
}

/// # Safety
///
/// The response must be either NULL or valid as documented in octelium.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_complete_request(
    tunnel: u64,
    request_id: u64,
    response: *const octelium_response_t,
) -> i32 {
    do_call(|| {
        let t = get_tunnel(tunnel)?;

        let Some(resp) = (unsafe { response.as_ref() }) else {
            return Err(Error::invalid_argument("The response is not set"));
        };

        let raw = RawResponse {
            result: resp.result,
            message: unsafe { get_message(resp.message) },
            tun_fd: resp.tun_fd,
            access_token: unsafe {
                get_str(resp.access_token, MAX_ACCESS_TOKEN_LEN, "access token")
            }
            .map(Zeroizing::new),
        };

        t.host().complete_request(request_id, raw)
    })
}

/// # Safety
///
/// The packets must be either NULL or valid as documented in octelium.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_send_packets(
    tunnel: u64,
    packets: *const octelium_packet_t,
    packets_len: usize,
) -> i32 {
    do_call(|| {
        let t = get_tunnel(tunnel)?;
        let pkts = unsafe { get_slice(packets, packets_len, MAX_PACKETS, "packets")? };

        t.send_packets(pkts.iter().map(|pkt| {
            if pkt.data.is_null() {
                return &[][..];
            }
            unsafe { std::slice::from_raw_parts(pkt.data, pkt.len) }
        }))
    })
}

/// # Safety
///
/// The stats must be either NULL or a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn octelium_tunnel_get_stats(
    tunnel: u64,
    stats: *mut octelium_stats_t,
) -> i32 {
    do_call(|| {
        if stats.is_null() {
            return Err(Error::invalid_argument("The stats are not set"));
        }

        let t = get_tunnel(tunnel)?;
        let ret = t.get_stats()?;

        unsafe {
            *stats = octelium_stats_t {
                state: ret.state,
                gateways: ret.gateways,
                connected_gateways: ret.connected_gateways,
                revision: ret.revision,
                tx_packets: ret.tx_packets,
                tx_bytes: ret.tx_bytes,
                rx_packets: ret.rx_packets,
                rx_bytes: ret.rx_bytes,
                tx_dropped_packets: ret.tx_dropped_packets,
                rx_dropped_packets: ret.rx_dropped_packets,
            };
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn octelium_tunnel_free(tunnel: u64) {
    let _ = catch_unwind(|| {
        if let Some(t) = TUNNELS.get(tunnel) {
            t.close();
            TUNNELS.delete(tunnel);
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn octelium_cleanup() -> i32 {
    do_call(cleanup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_str() {
        let s = c"hello";
        assert_eq!(unsafe { get_str(s.as_ptr(), 5, "s") }.unwrap(), "hello");
        assert!(unsafe { get_str(s.as_ptr(), 4, "s") }.is_err());
        assert_eq!(unsafe { get_str(std::ptr::null(), 4, "s") }.unwrap(), "");

        let invalid = [0xffu8 as c_char, 0];
        assert!(unsafe { get_str(invalid.as_ptr(), 4, "s") }.is_err());
    }

    #[test]
    fn test_get_message() {
        assert_eq!(unsafe { get_message(std::ptr::null()) }, "");
        assert_eq!(unsafe { get_message(c"hello".as_ptr()) }, "hello");

        let invalid = [b'a' as c_char, 0xffu8 as c_char, 0];
        assert_eq!(unsafe { get_message(invalid.as_ptr()) }, "a\u{fffd}");

        let long = CString::new(vec![b'a'; MAX_STRING_LEN + 1]).unwrap();
        assert_eq!(unsafe { get_message(long.as_ptr()) }.len(), MAX_STRING_LEN);
    }

    #[test]
    fn test_get_slice() {
        let arr = [1u8, 2, 3];
        assert_eq!(unsafe { get_slice(arr.as_ptr(), 3, 3, "a") }.unwrap(), &arr);
        assert!(unsafe { get_slice(arr.as_ptr(), 3, 2, "a") }.is_err());
        assert!(unsafe { get_slice::<u8>(std::ptr::null(), 1, 2, "a") }.is_err());
        assert!(
            unsafe { get_slice::<u8>(std::ptr::null(), 0, 2, "a") }
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_validate_device_name() {
        assert_eq!(validate_device_name("").unwrap(), DEFAULT_DEVICE_NAME);
        assert_eq!(validate_device_name("octelium-1").unwrap(), "octelium-1");
        assert!(validate_device_name("octelium-0123456789").is_err());
        assert!(validate_device_name("a/b").is_err());
    }

    #[test]
    fn test_do_call() {
        assert_eq!(do_call(|| Ok(())), OCTELIUM_OK);
        assert_eq!(
            do_call(|| Err(Error::invalid_argument("invalid"))),
            OCTELIUM_ERR_INVALID_ARGUMENT
        );
        let msg = unsafe { std::ffi::CStr::from_ptr(octelium_last_error()) };
        assert_eq!(msg.to_str().unwrap(), "invalid");

        assert_eq!(do_call(|| panic!("boom")), OCTELIUM_ERR_INTERNAL);
        let msg = unsafe { std::ffi::CStr::from_ptr(octelium_last_error()) };
        assert!(msg.to_str().unwrap().contains("boom"));
    }
}
