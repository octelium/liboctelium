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

mod common;

use std::collections::HashMap;
use std::ffi::{CStr, c_void};
use std::mem::{offset_of, size_of};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use octelium::abi::*;
use octelium::capi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

macro_rules! fields {
    ($t:ident: $($c:ident => $r:ident),* $(,)?) => {
        vec![
            (stringify!($t).to_string(), String::new(), size_of::<$t>()),
            $((stringify!($t).to_string(), stringify!($c).to_string(), offset_of!($t, $r)),)*
        ]
    };
}

fn get_rust_layout() -> Vec<(String, String, usize)> {
    [
        fields!(octelium_dual_stack_network_t: v4 => v4, v6 => v6),
        fields!(octelium_gateway_wireguard_t: public_key => public_key, port => port,
            keepalive_seconds => keepalive_seconds, use_preshared_key => use_preshared_key),
        fields!(octelium_gateway_quicv0_t: port => port, keepalive_seconds => keepalive_seconds),
        fields!(octelium_gateway_t: id => id, hostname => hostname, addresses => addresses,
            addresses_len => addresses_len, cidrs => cidrs, cidrs_len => cidrs_len,
            wireguard => wireguard, quicv0 => quicv0),
        fields!(octelium_connection_state_t: mtu => mtu, l3_mode => l3_mode,
            x25519_key => x25519_key, x25519_key_len => x25519_key_len,
            wireguard_preshared_key_root => wireguard_preshared_key_root,
            wireguard_preshared_key_root_len => wireguard_preshared_key_root_len,
            addresses => addresses,
            addresses_len => addresses_len, gateways => gateways, gateways_len => gateways_len,
            dns_servers => dns_servers, dns_servers_len => dns_servers_len, cidr => cidr),
        fields!(octelium_preferences_t: tunnel_mode => tunnel_mode,
            implementation_mode => implementation_mode, dns_mode => dns_mode,
            mtu => mtu, keepalive_seconds => keepalive_seconds),
        fields!(octelium_config_t: domain => domain, state => state, preferences => preferences),
        fields!(octelium_network_state_t: is_available => is_available, id => id),
        fields!(octelium_prefix_t: address => address, prefix_len => prefix_len),
        fields!(octelium_dns_config_t: servers => servers, servers_len => servers_len,
            search_domains => search_domains, search_domains_len => search_domains_len,
            match_domains => match_domains, match_domains_len => match_domains_len,
            match_all_domains => match_all_domains),
        fields!(octelium_network_config_t: generation => generation, addresses => addresses,
            addresses_len => addresses_len, routes => routes, routes_len => routes_len,
            dns => dns, mtu => mtu),
        fields!(octelium_request_t: type => typ, network_config => network_config),
        fields!(octelium_response_t: result => result, message => message, tun_fd => tun_fd,
            access_token => access_token),
        fields!(octelium_network_info_t: device_name => device_name,
            implementation_mode => implementation_mode, mtu => mtu,
            is_dns_configured => is_dns_configured),
        fields!(octelium_event_t: type => typ, state => state, error => error,
            log_level => log_level, created_at => created_at, revision => revision,
            message => message, network_info => network_info),
        fields!(octelium_stats_t: state => state, gateways => gateways,
            connected_gateways => connected_gateways, revision => revision,
            tx_packets => tx_packets, tx_bytes => tx_bytes, rx_packets => rx_packets,
            rx_bytes => rx_bytes, tx_dropped_packets => tx_dropped_packets,
            rx_dropped_packets => rx_dropped_packets),
        fields!(octelium_packet_t: data => data, len => len),
        fields!(octelium_tunnel_opts_t: ctx => ctx, on_event => on_event,
            on_request => on_request, protect_socket => protect_socket,
            read_packets => read_packets, write_packets => write_packets, platform => platform,
            log_level => log_level, device_name => device_name, root_certs => root_certs,
            insecure_tls => insecure_tls),
    ]
    .concat()
}

macro_rules! signatures {
    ($($f:ident: $t:ident => $c:literal),* $(,)?) => {{
        $(let _: $t = $f;)*
        vec![$((stringify!($f), $c),)*]
    }};
}

// get_signatures returns the C types of the functions. Their Rust types are
// checked while compiling.
fn get_signatures() -> Vec<(&'static str, &'static str)> {
    signatures!(
        octelium_abi_version: octelium_abi_version_fn => "uint32_t (*)(void)",
        octelium_version: octelium_version_fn => "const char *(*)(void)",
        octelium_last_error: octelium_last_error_fn => "const char *(*)(void)",
        octelium_tunnel_new: octelium_tunnel_new_fn =>
            "int32_t (*)(uint32_t, const octelium_tunnel_opts_t *, uint64_t *)",
        octelium_tunnel_set_config: octelium_tunnel_set_config_fn =>
            "int32_t (*)(uint64_t, const octelium_config_t *, uint64_t *)",
        octelium_tunnel_set_network_state: octelium_tunnel_set_network_state_fn =>
            "int32_t (*)(uint64_t, const octelium_network_state_t *)",
        octelium_tunnel_complete_request: octelium_tunnel_complete_request_fn =>
            "int32_t (*)(uint64_t, uint64_t, const octelium_response_t *)",
        octelium_tunnel_send_packets: octelium_tunnel_send_packets_fn =>
            "int32_t (*)(uint64_t, const octelium_packet_t *, size_t)",
        octelium_tunnel_get_stats: octelium_tunnel_get_stats_fn =>
            "int32_t (*)(uint64_t, octelium_stats_t *)",
        octelium_tunnel_free: octelium_tunnel_free_fn => "void (*)(uint64_t)",
        octelium_cleanup: octelium_cleanup_fn => "int32_t (*)(void)",
    )
}

const CALLBACKS: [(&str, &str); 5] = [
    ("on_event", "void (*)(void *, const octelium_event_t *)"),
    (
        "on_request",
        "void (*)(void *, uint64_t, const octelium_request_t *)",
    ),
    ("protect_socket", "int32_t (*)(void *, intptr_t)"),
    ("read_packets", "void (*)(void *)"),
    (
        "write_packets",
        "void (*)(void *, const octelium_packet_t *, size_t)",
    ),
];

// get_constants returns the constants of src/abi.rs.
fn get_constants() -> Vec<(&'static str, i64)> {
    include_str!("../src/abi.rs")
        .lines()
        .filter_map(|l| l.strip_prefix("pub const ")?.split_once(':'))
        .filter_map(|(name, l)| {
            let val = l.split_once('=')?.1.trim().trim_end_matches(';');
            Some((name, val.parse().ok()?))
        })
        .collect()
}

#[test]
fn test_c_constants() {
    let constants = get_constants();
    let header = include_str!("../include/octelium.h");

    for name in header
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| {
            s.starts_with("OCTELIUM_") && !["OCTELIUM_H", "OCTELIUM_ABI_VERSION"].contains(s)
        })
    {
        assert!(constants.iter().any(|(n, _)| *n == name), "{name}");
    }
}

// test_c_layout compiles a C program against include/octelium.h and checks
// that the constants, the signatures and the layout of every struct are
// identical to those of the Rust ones.
#[test]
fn test_c_layout() {
    let layout = get_rust_layout();
    let constants = get_constants();
    assert!(!constants.is_empty());

    let mut src = String::from(
        "#include <stddef.h>\n#include <stdio.h>\n#include \"octelium.h\"\nint main(void) {\n",
    );
    for (f, t) in get_signatures() {
        src += &format!("_Static_assert(_Generic(&{f}, {t}: 1, default: 0), \"{f}\");\n");
    }
    for (f, t) in CALLBACKS {
        src += &format!(
            "_Static_assert(_Generic(((octelium_tunnel_opts_t *)0)->{f}, {t}: 1, default: 0), \"{f}\");\n"
        );
    }
    for (name, val) in &constants {
        src += &format!("_Static_assert({name} == {val}, \"{name}\");\n");
    }
    for (t, f, _) in &layout {
        if f.is_empty() {
            src += &format!("printf(\"{t}. %zu\\n\", sizeof({t}));\n");
        } else {
            src += &format!("printf(\"{t}.{f} %zu\\n\", offsetof({t}, {f}));\n");
        }
    }
    src += "printf(\"abi %u\\n\", (unsigned)OCTELIUM_ABI_VERSION);\nreturn 0;\n}\n";

    let dir = std::env::temp_dir().join(format!("octelium-abi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src_path = dir.join("layout.c");
    let bin_path = dir.join(format!("layout{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&src_path, src).unwrap();

    let include = concat!(env!("CARGO_MANIFEST_DIR"), "/include");
    let cc = if cfg!(windows) { "clang" } else { "cc" };
    let out = Command::new(std::env::var("CC").unwrap_or_else(|_| cc.to_string()))
        .args(["-std=c11", "-Wall", "-Werror", "-I", include, "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .output()
        .expect("Could not run the C compiler");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(&bin_path).output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    let c: HashMap<&str, usize> = out
        .lines()
        .map(|l| {
            let (k, v) = l.split_once(' ').unwrap();
            (k, v.parse().unwrap())
        })
        .collect();

    for (t, f, v) in &layout {
        assert_eq!(c[format!("{t}.{f}").as_str()], *v, "{t}.{f}");
    }

    assert_eq!(c["abi"], OCTELIUM_ABI_VERSION as usize);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_version() {
    assert_eq!(octelium_abi_version(), OCTELIUM_ABI_VERSION);
    let version = unsafe { CStr::from_ptr(octelium_version()) };
    assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
}

#[cfg(unix)]
#[test]
fn test_cleanup() {
    assert_eq!(octelium_cleanup(), OCTELIUM_OK);
    assert_eq!(get_last_error(), "");
}

#[test]
fn test_tunnel_new() {
    let host = TestHost::new();
    let opts = octelium_tunnel_opts_t {
        read_packets: cfg!(windows).then_some(read_packets_noop),
        write_packets: cfg!(windows).then_some(write_packets_noop),
        ..host.get_opts()
    };
    let mut tunnel = 7;

    let ret =
        unsafe { octelium_tunnel_new((OCTELIUM_ABI_VERSION_MAJOR + 1) << 16, &opts, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_UNSUPPORTED);
    assert_eq!(tunnel, 0);
    assert!(get_last_error().contains("Incompatible ABI version"));

    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION + 1, &opts, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_UNSUPPORTED);

    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, std::ptr::null(), &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &opts, std::ptr::null_mut()) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let mut invalid = opts;
    invalid.on_event = None;
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let mut invalid = opts;
    invalid.platform = 9;
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let mut invalid = opts;
    invalid.read_packets = Some(read_packets_noop);
    invalid.write_packets = None;
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    #[cfg(windows)]
    {
        invalid.read_packets = None;
        let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
        assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);
        assert!(get_last_error().contains("Windows"), "{}", get_last_error());
        invalid.read_packets = Some(read_packets_noop);
    }

    invalid.write_packets = Some(write_packets_noop);
    invalid.platform = OCTELIUM_PLATFORM_NATIVE;
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);
    assert!(get_last_error().contains("HOST"), "{}", get_last_error());

    let mut invalid = opts;
    invalid.log_level = 9;
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let mut invalid = opts;
    invalid.device_name = c"invalid/name".as_ptr();
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);

    let mut invalid = opts;
    invalid.root_certs = c"invalid".as_ptr();
    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &invalid, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);
    assert!(get_last_error().contains("root cert"));

    let ret = unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &opts, &mut tunnel) };
    assert_eq!(ret, OCTELIUM_OK);
    assert_ne!(tunnel, 0);
    assert_eq!(get_last_error(), "");

    let st = get_stats(tunnel);
    assert_eq!(st.state, OCTELIUM_STATE_IDLE);

    octelium_tunnel_free(tunnel);
    octelium_tunnel_free(tunnel);
    octelium_tunnel_free(0);

    let mut st = octelium_stats_t::default();
    assert_eq!(
        unsafe { octelium_tunnel_get_stats(tunnel, &mut st) },
        OCTELIUM_ERR_NOT_FOUND
    );
    assert_eq!(set_network_state(tunnel, true, ""), OCTELIUM_ERR_NOT_FOUND);
}

#[test]
fn test_set_config_validation() {
    let host = TestHost::new();
    let guard = host.new_tunnel();
    let tunnel = guard.id();

    assert_eq!(
        unsafe { octelium_tunnel_set_config(tunnel, std::ptr::null(), std::ptr::null_mut()) },
        OCTELIUM_ERR_INVALID_ARGUMENT
    );

    type Case = (Box<dyn Fn(&mut ConfigSpec)>, &'static str);

    let cases: Vec<Case> = vec![
        (
            Box::new(|s| s.domain = String::new()),
            "The Cluster domain is not set",
        ),
        (
            Box::new(|s| s.domain = "localhost".to_string()),
            "Invalid Cluster domain",
        ),
        (Box::new(|s| s.tunnel_mode = 7), "Unsupported tunnelMode"),
        (Box::new(|s| s.dns_mode = 7), "Unsupported DNS mode"),
        (Box::new(|s| s.l3_mode = 7), "Unsupported l3Mode"),
        (Box::new(|s| s.key = None), "private key is not set"),
        (
            Box::new(|s| s.preshared_key_root = vec![1; 16]),
            "preshared key root must be 32 bytes",
        ),
        (Box::new(|s| s.keepalive_seconds = -2), "Invalid keepalive"),
        (
            Box::new(|s| s.cidr.0 = "0.0.0.0/0".to_string()),
            "cannot be a default route",
        ),
        (
            Box::new(|s| s.addresses.clear()),
            "No addresses found for the connection",
        ),
        (
            Box::new(|s| s.mtu = 1200),
            "The MTU must be at least 1280 for IPv6",
        ),
        (Box::new(|s| s.mtu = 100), "The MTU must be between"),
        (Box::new(|s| s.pref_mtu = 1600), "The MTU must be between"),
        (
            Box::new(|s| s.addresses = vec![("fdee::1/128".to_string(), String::new())]),
            "Invalid prefix family",
        ),
        (
            Box::new(|s| s.addresses = vec![("10.0.0.1".to_string(), String::new())]),
            "Invalid prefix",
        ),
        (
            Box::new(|s| s.dns_servers = vec!["x".to_string()]),
            "Invalid IP address",
        ),
        (
            Box::new(|s| {
                s.dns_mode = OCTELIUM_DNS_MODE_FULL;
                s.dns_servers.clear();
            }),
            "no DNS server",
        ),
        (
            Box::new(|s| s.gateways[0].cidrs = vec!["10.0.0.0/33".to_string()]),
            "Invalid prefix",
        ),
        (
            Box::new(|s| s.gateways[0].wireguard.as_mut().unwrap().0 = "invalid".to_string()),
            "Invalid WireGuard public key",
        ),
        (
            Box::new(|s| s.gateways[0].wireguard.as_mut().unwrap().1 = 70000),
            "Invalid port",
        ),
        (
            Box::new(|s| s.gateways[0].id = String::new()),
            "The Gateway ID is not set",
        ),
        (
            Box::new(|s| {
                let gw = GatewaySpec {
                    id: s.gateways[0].id.clone(),
                    hostname: String::new(),
                    addresses: vec![],
                    cidrs: vec![],
                    wireguard: None,
                    use_preshared_key: false,
                    quicv0: None,
                };
                s.gateways.push(gw);
            }),
            "Duplicate Gateway",
        ),
    ];

    for (f, msg) in cases {
        let mut spec = get_valid_spec();
        f(&mut spec);
        assert_eq!(spec.apply(tunnel), OCTELIUM_ERR_INVALID_ARGUMENT, "{msg}");
        assert!(
            get_last_error().contains(msg),
            "{} does not contain {msg}",
            get_last_error()
        );
    }

    assert!(host.get_states().is_empty());
    assert!(host.network_configs.lock().unwrap().is_empty());
}

fn get_valid_spec() -> ConfigSpec {
    get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "gw-1".to_string(),
            hostname: "gw-1.example.com".to_string(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.1.0/24".to_string()],
            wireguard: Some((
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_string(),
                51820,
            )),
            use_preshared_key: false,
            quicv0: None,
        }],
    )
}

#[test]
fn test_complete_request() {
    let host = TestHost::new();
    let guard = host.new_tunnel();
    let tunnel = guard.id();

    let resp = octelium_response_t {
        result: OCTELIUM_OK,
        message: std::ptr::null(),
        tun_fd: -1,
        access_token: std::ptr::null(),
    };

    assert_eq!(
        unsafe { octelium_tunnel_complete_request(tunnel, 12345, &resp) },
        OCTELIUM_ERR_NOT_FOUND
    );
    assert_eq!(
        unsafe { octelium_tunnel_complete_request(tunnel, 1, std::ptr::null()) },
        OCTELIUM_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { octelium_tunnel_complete_request(tunnel + 1000, 1, &resp) },
        OCTELIUM_ERR_NOT_FOUND
    );
}

// test_platform_failure checks that the tunnel fails whenever the host
// cannot establish the tunnel interface.
#[cfg(unix)]
#[test]
fn test_platform_failure() {
    let host = TestHost::new();
    host.tun_fd.store(-1, Ordering::SeqCst);

    let guard = host.new_tunnel_with_opts(&octelium_tunnel_opts_t {
        read_packets: None,
        write_packets: None,
        ..host.get_opts()
    });
    let tunnel = guard.id();

    assert_eq!(
        get_valid_spec().apply(tunnel),
        OCTELIUM_OK,
        "{}",
        get_last_error()
    );

    let ev = host.wait_state(OCTELIUM_STATE_FAILED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_ERR_PLATFORM, "{ev:?}");
    assert!(ev.message.contains("TUN file descriptor"), "{ev:?}");

    let st = get_stats(tunnel);
    assert_eq!(st.state, OCTELIUM_STATE_FAILED);

    // The host retries with a valid TUN file descriptor.
    let tun = TunPair::new();
    host.set_tun(&tun);

    let revision = get_valid_spec().apply_revision(tunnel);
    let ev = host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_CONNECTING, "{ev:?}");
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    assert_eq!(get_stats(tunnel).revision, revision);

    let pkt = octelium_packet_t {
        data: std::ptr::null(),
        len: 0,
    };
    assert_eq!(
        unsafe { octelium_tunnel_send_packets(tunnel, &pkt, 1) },
        OCTELIUM_ERR_UNSUPPORTED
    );
}

static FREE_FROM_CALLBACK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

unsafe extern "C" fn on_event_free(_ctx: *mut c_void, event: *const octelium_event_t) {
    let event = unsafe { &*event };
    if event.typ == OCTELIUM_EVENT_STATE {
        octelium_tunnel_free(FREE_FROM_CALLBACK.load(Ordering::SeqCst));
    }
}

unsafe extern "C" fn on_request_noop(
    _ctx: *mut c_void,
    _request_id: u64,
    _request: *const octelium_request_t,
) {
}

// test_free_from_callback checks that freeing the tunnel from within a
// callback, which is forbidden, does not deadlock.
#[test]
fn test_free_from_callback() {
    let opts = octelium_tunnel_opts_t {
        ctx: std::ptr::null_mut(),
        on_event: Some(on_event_free),
        on_request: Some(on_request_noop),
        protect_socket: None,
        read_packets: cfg!(windows).then_some(read_packets_noop),
        write_packets: cfg!(windows).then_some(write_packets_noop),
        platform: OCTELIUM_PLATFORM_HOST,
        log_level: OCTELIUM_LOG_LEVEL_ERROR,
        device_name: std::ptr::null(),
        root_certs: std::ptr::null(),
        insecure_tls: 0,
    };

    let mut tunnel = 0;
    assert_eq!(
        unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &opts, &mut tunnel) },
        OCTELIUM_OK
    );
    FREE_FROM_CALLBACK.store(tunnel, Ordering::SeqCst);

    assert_eq!(get_valid_spec().apply(tunnel), OCTELIUM_OK);

    let deadline = std::time::Instant::now() + TIMEOUT;
    while set_network_state(tunnel, true, "") != OCTELIUM_ERR_NOT_FOUND {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
}

// test_free_pending_request checks that freeing the tunnel abandons the
// pending requests and that completing them afterwards fails.
#[test]
fn test_free_pending_request() {
    let opts = octelium_tunnel_opts_t {
        ctx: std::ptr::null_mut(),
        on_event: Some(on_event_noop),
        on_request: Some(on_request_noop),
        protect_socket: None,
        read_packets: cfg!(windows).then_some(read_packets_noop),
        write_packets: cfg!(windows).then_some(write_packets_noop),
        platform: OCTELIUM_PLATFORM_HOST,
        log_level: OCTELIUM_LOG_LEVEL_ERROR,
        device_name: std::ptr::null(),
        root_certs: std::ptr::null(),
        insecure_tls: 0,
    };

    let mut tunnel = 0;
    assert_eq!(
        unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &opts, &mut tunnel) },
        OCTELIUM_OK
    );
    assert_eq!(get_valid_spec().apply(tunnel), OCTELIUM_OK);

    std::thread::sleep(Duration::from_millis(100));

    let start = std::time::Instant::now();
    octelium_tunnel_free(tunnel);
    assert!(start.elapsed() < Duration::from_secs(3));

    let resp = octelium_response_t {
        result: OCTELIUM_OK,
        message: std::ptr::null(),
        tun_fd: -1,
        access_token: std::ptr::null(),
    };
    assert_eq!(
        unsafe { octelium_tunnel_complete_request(tunnel, 1, &resp) },
        OCTELIUM_ERR_NOT_FOUND
    );
}

unsafe extern "C" fn read_packets_noop(_ctx: *mut c_void) {}

unsafe extern "C" fn write_packets_noop(
    _ctx: *mut c_void,
    _packets: *const octelium_packet_t,
    _packets_len: usize,
) {
}

unsafe extern "C" fn on_event_noop(_ctx: *mut c_void, _event: *const octelium_event_t) {}
