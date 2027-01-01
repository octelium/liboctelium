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

//! The native platform tests create real tunnel interfaces. They require
//! CAP_NET_ADMIN and CAP_SYS_ADMIN, e.g.
//! `unshare -rn cargo test --test native_linux -- --ignored`. Every test runs
//! within its own network and mount namespaces.

#![cfg(target_os = "linux")]

mod common;

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;
use std::time::{Duration, Instant};

use common::wg::*;
use common::*;
use octelium::abi::*;
use octelium::capi::*;
use tokio::runtime::Runtime;

const TIMEOUT: Duration = Duration::from_secs(10);
const FAILING_TIMEOUT: Duration = Duration::from_secs(40);

const DEVICE_NAME: &str = "octelium-test";

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const RESOLV_CONF: &str = "nameserver 192.0.2.53\nsearch lan\noptions edns0\n";

const CLIENT_SECRET: [u8; 32] = [1u8; 32];

const BIN_DIR: &str = "/run/bin";
const RESOLVED_DIR: &str = "/run/systemd/resolve";

const SYSTEMCTL: &str = "#!/bin/sh\ntest -e /run/systemd/resolve/active\n";
const RESOLVECTL: &str = r#"#!/bin/sh
dir=/run/systemd/resolve
test -e $dir/failing && exit 1
cmd=$1
name=$2
shift 2
index=$(ip -o link show dev $name | cut -d: -f1)
if [ $cmd = revert ]; then
	rm -f $dir/$index.* $dir/netif/$index
elif [ $# = 0 ]; then
	echo "Link $index ($name): $(cat $dir/$index.$cmd)"
else
	echo "$*" > $dir/$index.$cmd
	echo "$*" > $dir/netif/$index.tmp
	mv $dir/netif/$index.tmp $dir/netif/$index
fi
"#;

fn try_run(args: &[&str]) -> Result<String, String> {
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8(out.stdout).unwrap())
}

fn run(args: &[&str]) -> String {
    try_run(args).unwrap_or_else(|e| panic!("{args:?}: {e}"))
}

fn has_link(name: &str) -> bool {
    try_run(&["ip", "link", "show", "dev", name]).is_ok()
}

fn wait(msg: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !f() {
        assert!(Instant::now() < deadline, "Timed out waiting: {msg}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn mount(src: &str, dst: &str, typ: &str, flags: libc::c_ulong) {
    let [src, dst, typ] = [src, dst, typ].map(|s| CString::new(s).unwrap());
    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            typ.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(ret, 0, "{dst:?}: {}", std::io::Error::last_os_error());
}

struct Namespace {
    dir: PathBuf,
}

impl Namespace {
    fn new(name: &str) -> Namespace {
        static PATH: Once = Once::new();
        PATH.call_once(|| {
            let path = std::env::var("PATH").unwrap();
            unsafe { std::env::set_var("PATH", format!("{BIN_DIR}:{path}")) };
        });

        let ret = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        assert_eq!(ret, 0, "{}", std::io::Error::last_os_error());
        mount("none", "/", "", libc::MS_REC | libc::MS_PRIVATE);

        let dir =
            std::env::temp_dir().join(format!("liboctelium-native-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        mount(
            "/etc",
            dir.to_str().unwrap(),
            "",
            libc::MS_BIND | libc::MS_REC,
        );

        mount("tmpfs", "/etc", "tmpfs", 0);
        mount("tmpfs", "/run", "tmpfs", 0);
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name() != "resolv.conf" {
                let path = PathBuf::from("/etc").join(entry.file_name());
                std::os::unix::fs::symlink(entry.path(), path).unwrap();
            }
        }
        std::fs::write(RESOLV_CONF_PATH, RESOLV_CONF).unwrap();

        run(&["ip", "link", "set", "lo", "up"]);

        Namespace { dir }
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let dir = CString::new(self.dir.to_str().unwrap()).unwrap();
        if unsafe { libc::umount2(dir.as_ptr(), libc::MNT_DETACH) } == 0 {
            let _ = std::fs::remove_dir(&self.dir);
        }
    }
}

fn get_spec(gw: &Gateway) -> ConfigSpec {
    ConfigSpec {
        dns_mode: OCTELIUM_DNS_MODE_FULL,
        ..get_native_config_spec(gw, CLIENT_SECRET)
    }
}

fn add_resolved() {
    std::fs::create_dir_all(BIN_DIR).unwrap();
    std::fs::create_dir_all(Path::new(RESOLVED_DIR).join("netif")).unwrap();
    for (name, content) in [("systemctl", SYSTEMCTL), ("resolvectl", RESOLVECTL)] {
        let path = Path::new(BIN_DIR).join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
    }
    std::fs::write(Path::new(RESOLVED_DIR).join("active"), "").unwrap();
}

fn read_resolv_conf() -> String {
    std::fs::read_to_string(RESOLV_CONF_PATH).unwrap()
}

fn get_resolv_conf_lines() -> Vec<String> {
    read_resolv_conf()
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.to_string())
        .collect()
}

fn append(path: &str, content: &str) {
    use std::io::Write;

    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(content.as_bytes()).unwrap();
}

fn get_tx_bytes() -> u64 {
    run(&["wg", "show", DEVICE_NAME, "transfer"])
        .lines()
        .map(|line| {
            let tx = line.split_whitespace().nth(2).unwrap();
            tx.parse::<u64>().unwrap()
        })
        .sum()
}

fn new_tunnel(host: &std::sync::Arc<TestHost>, name: &str) -> TunnelGuard {
    let device_name = CString::new(name).unwrap();
    host.new_tunnel_with_opts(&octelium_tunnel_opts_t {
        device_name: device_name.as_ptr(),
        ..host.get_native_opts()
    })
}

fn get_mode(host: &TestHost) -> u32 {
    host.get_network_info().unwrap().implementation_mode
}

fn check_link(mode: u32) {
    let link = run(&["ip", "-d", "link", "show", "dev", DEVICE_NAME]);
    let typ = match mode {
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL => "wireguard",
        _ => "tun type tun",
    };
    assert!(link.contains(typ), "{link}");
}

fn get_network_err() -> Option<String> {
    for (args, ret) in [
        (&["link"][..], "mtu 1300"),
        (&["link"], ",UP"),
        (&["-4", "addr"], "10.200.0.2/32"),
        (&["-6", "addr"], "fdee:200::2/128"),
        (&["-4", "route"], "10.100.0.0/16"),
        (&["-6", "route"], "fdee:100::/64"),
    ] {
        let out = run(&[&["ip"], args, &["show", "dev", DEVICE_NAME]].concat());
        if !out.contains(ret) {
            return Some(format!("{args:?}: {ret} is missing: {out}"));
        }
    }

    None
}

fn check_native(preference: u32, mode: u32) {
    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    let tunnel = guard.id();

    let mut spec = get_spec(&gw);
    spec.implementation_mode = preference;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");

    assert!(host.network_configs.lock().unwrap().is_empty());

    let info = host.get_network_info().unwrap();
    assert_eq!(info.device_name, DEVICE_NAME);
    assert_eq!(info.implementation_mode, mode);
    assert_eq!(info.mtu, 1300);
    assert!(info.is_dns_configured);

    check_link(mode);
    assert_eq!(get_network_err(), None);
    check_native_exchange(&rt, &mut gw);

    let stats = get_stats(tunnel);
    assert_eq!(stats.gateways, 1);
    assert_eq!(stats.connected_gateways, 1);
    wait("the stats", || {
        let stats = get_stats(tunnel);
        stats.tx_packets > 0 && stats.tx_bytes >= 33 && stats.rx_packets > 0 && stats.rx_bytes >= 33
    });

    for args in [
        &["ip", "addr", "del", "10.200.0.2/32", "dev", DEVICE_NAME][..],
        &["ip", "route", "del", "10.100.0.0/16", "dev", DEVICE_NAME],
        &["ip", "link", "set", DEVICE_NAME, "mtu", "1400"],
        &["ip", "link", "set", DEVICE_NAME, "down"],
    ] {
        run(args);
        wait(&format!("{args:?}"), || get_network_err().is_none());
    }
    check_native_exchange(&rt, &mut gw);

    // Updating the routes replaces the stale ones.
    spec.cidr = ("10.101.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_DISABLED;
    let revision = spec.apply_revision(tunnel);
    host.wait_revision(revision, TIMEOUT);

    let routes = run(&["ip", "route", "show", "dev", DEVICE_NAME]);
    assert!(routes.contains("10.101.0.0/16"), "{routes}");
    assert!(!routes.contains("10.100.0.0/16"), "{routes}");
    let routes = run(&["ip", "-6", "route", "show", "dev", DEVICE_NAME]);
    assert!(!routes.contains("fdee:100::/64"), "{routes}");

    // The route of another interface is not used.
    for (cidr, is_ipv6) in [("10.102.0.0/16", false), ("fdee:102::/64", true)] {
        run(&["ip", "route", "add", cidr, "dev", "lo"]);
        spec.cidr = if is_ipv6 {
            (String::new(), cidr.to_string())
        } else {
            (cidr.to_string(), String::new())
        };
        let revision = spec.apply_revision(tunnel);
        let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
        assert!(ev.message.contains("belongs to the device: lo"), "{ev:?}");
        assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
        assert!(ev.revision < revision);

        run(&["ip", "route", "del", cidr, "dev", "lo"]);
        let ev = host.wait_revision(revision, TIMEOUT);
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    }

    let stats = get_stats(tunnel);
    let n = host.get_states().len();
    run(&["ip", "link", "del", DEVICE_NAME]);
    wait("reconnecting", || {
        host.get_states()[n..]
            .iter()
            .any(|ev| ev.state == OCTELIUM_STATE_RECONNECTING)
    });
    wait("connected", || {
        host.get_states().last().unwrap().state == OCTELIUM_STATE_CONNECTED
    });
    check_link(mode);
    assert!(get_stats(tunnel).tx_packets >= stats.tx_packets);

    drop(guard);
    assert!(!has_link(DEVICE_NAME));
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_kernel() {
    let _ns = Namespace::new("kernel");
    check_native(
        OCTELIUM_IMPLEMENTATION_MODE_DEFAULT,
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL,
    );
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_tun() {
    let _ns = Namespace::new("tun");
    check_native(
        OCTELIUM_IMPLEMENTATION_MODE_TUN,
        OCTELIUM_IMPLEMENTATION_MODE_TUN,
    );
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_mode_change() {
    let _ns = Namespace::new("mode-change");

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    let mut spec = get_spec(&gw);

    use {
        OCTELIUM_IMPLEMENTATION_MODE_DEFAULT as DEFAULT,
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL as KERNEL, OCTELIUM_IMPLEMENTATION_MODE_TUN as TUN,
        OCTELIUM_TUNNEL_MODE_QUICV0 as QUICV0, OCTELIUM_TUNNEL_MODE_WIREGUARD as WIREGUARD,
    };

    for (tunnel_mode, preference, mode) in [
        (WIREGUARD, DEFAULT, KERNEL),
        (WIREGUARD, TUN, TUN),
        (WIREGUARD, KERNEL, KERNEL),
        (QUICV0, KERNEL, TUN),
        (WIREGUARD, DEFAULT, KERNEL),
    ] {
        spec.tunnel_mode = tunnel_mode;
        spec.implementation_mode = preference;
        let revision = spec.apply_revision(guard.id());

        if tunnel_mode == WIREGUARD {
            host.wait_revision(revision, TIMEOUT);
            wait("connected", || {
                host.get_states().last().unwrap().state == OCTELIUM_STATE_CONNECTED
            });
            check_native_exchange(&rt, &mut gw);
        } else {
            wait("the TUN device", || {
                host.get_network_info()
                    .is_some_and(|i| i.implementation_mode == TUN)
            });
        }

        assert_eq!(get_mode(&host), mode);
        check_link(mode);
        assert!(
            host.get_states()
                .iter()
                .all(|ev| ev.state != OCTELIUM_STATE_FAILED)
        );
    }

    drop(guard);
    assert!(!has_link(DEVICE_NAME));
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_gateways() {
    let _ns = Namespace::new("gateways");

    let rt = Runtime::new().unwrap();
    let preshared_key_root: Vec<u8> = (0..32).collect();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let gw2 = rt.block_on(new_gateway([3u8; 32], CLIENT_SECRET));

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    let tunnel = guard.id();
    let wait_connected = |n: u32| {
        wait(&format!("{n} gws"), || {
            let stats = get_stats(tunnel);
            stats.gateways == n && stats.connected_gateways == n
        })
    };
    let get_allowed_ips = || run(&["wg", "show", DEVICE_NAME, "allowed-ips"]);

    let mut spec = get_spec(&gw);
    spec.preshared_key_root = preshared_key_root;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait_connected(1);

    spec.gateways.push(GatewaySpec {
        id: "gw-2".to_string(),
        hostname: String::new(),
        addresses: vec!["127.0.0.1".to_string()],
        cidrs: (0..600)
            .map(|i| format!("10.{}.{}.0/24", 110 + i / 256, i % 256))
            .chain(["10.100.0.0/16".to_string()])
            .collect(),
        wireguard: Some((gw2.public_key.clone(), gw2.port as i32)),
        use_preshared_key: false,
        quicv0: None,
    });
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait_connected(2);

    let get_cidrs = |public_key: &str| -> Vec<String> {
        get_allowed_ips()
            .lines()
            .find(|line| line.starts_with(public_key))
            .map(|line| {
                line.split_whitespace()
                    .skip(1)
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(get_cidrs(&gw.public_key), ["10.100.0.0/16"]);
    assert_eq!(get_cidrs(&gw2.public_key).len(), 600);
    check_native_exchange(&rt, &mut gw);

    let handshakes = run(&["wg", "show", DEVICE_NAME, "latest-handshakes"]);
    spec.gateways[1].cidrs.truncate(1);
    let revision = spec.apply_revision(tunnel);
    host.wait_revision(revision, TIMEOUT);
    wait("the CIDRs", || get_cidrs(&gw2.public_key).len() == 1);
    assert_eq!(
        run(&["wg", "show", DEVICE_NAME, "latest-handshakes"]),
        handshakes
    );

    let other_key = get_public_key([9u8; 32]);
    run(&[
        "wg",
        "set",
        DEVICE_NAME,
        "peer",
        &other_key,
        "allowed-ips",
        "10.100.0.0/16",
    ]);
    assert_eq!(get_cidrs(&gw.public_key), ["(none)"]);
    wait("the CIDRs", || {
        get_cidrs(&gw.public_key) == ["10.100.0.0/16"] && get_allowed_ips().lines().count() == 2
    });
    check_native_exchange(&rt, &mut gw);

    run(&[
        "wg",
        "set",
        DEVICE_NAME,
        "peer",
        &gw.public_key,
        "remove",
        "peer",
        &other_key,
        "allowed-ips",
        "10.100.0.0/16",
    ]);
    wait("the peers", || {
        get_cidrs(&gw.public_key) == ["10.100.0.0/16"] && get_allowed_ips().lines().count() == 2
    });
    wait_connected(2);
    check_native_exchange(&rt, &mut gw);

    let get_handshake = || run(&["wg", "show", DEVICE_NAME, "latest-handshakes"]);
    let handshake = get_handshake();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(set_network_state(tunnel, true, "network-2"), OCTELIUM_OK);
    wait("the handshakes", || {
        let cur = get_handshake();
        cur.lines()
            .zip(handshake.lines())
            .all(|(cur, prev)| cur != prev)
    });
    check_native_exchange(&rt, &mut gw);
    assert_eq!(
        host.get_states().last().unwrap().state,
        OCTELIUM_STATE_CONNECTED
    );

    spec.gateways.remove(1);
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait_connected(1);
    wait("the removed peer", || {
        get_allowed_ips().lines().count() == 1
    });

    spec.gateways[0].use_preshared_key = true;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait("the preshared key", || {
        !run(&["wg", "show", DEVICE_NAME, "preshared-keys"]).contains("(none)")
    });
    check_native_exchange(&rt, &mut gw);
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_gateway_address() {
    let _ns = Namespace::new("gateway-address");

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    run(&["ip", "link", "add", "dummy0", "type", "dummy"]);
    run(&["ip", "addr", "add", "192.0.2.1/24", "dev", "dummy0"]);
    run(&["ip", "link", "set", "dummy0", "up"]);

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);

    let mut spec = get_spec(&gw);
    spec.gateways[0].addresses = vec!["192.0.2.2".to_string(), "127.0.0.1".to_string()];
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, FAILING_TIMEOUT);
    check_native_exchange(&rt, &mut gw);
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_unreachable() {
    let _ns = Namespace::new("unreachable");

    let rt = Runtime::new().unwrap();
    let port = free_port();

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "gw-1".to_string(),
            hostname: String::new(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.0.0/16".to_string()],
            wireguard: Some((get_public_key([2u8; 32]), port as i32)),
            use_preshared_key: false,
            quicv0: None,
        }],
    );
    spec.key = Some(CLIENT_SECRET);
    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());

    let ev = host.wait_error(OCTELIUM_ERR_TRANSPORT, FAILING_TIMEOUT);
    assert!(ev.message.contains("Could not reach any Gateway"), "{ev:?}");

    let mut gw = rt.block_on(new_gateway_with_opts([2u8; 32], CLIENT_SECRET, None, port));
    assert_eq!(set_network_state(guard.id(), true, ""), OCTELIUM_OK);
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    check_native_exchange(&rt, &mut gw);
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_resolv_conf() {
    let _ns = Namespace::new("resolv-conf");

    let rt = Runtime::new().unwrap();
    let gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let mut spec = get_spec(&gw);
    spec.dns_mode = OCTELIUM_DNS_MODE_DEFAULT;

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_ERR_PLATFORM, "{ev:?}");
    assert!(ev.message.contains("used for all the domains"), "{ev:?}");
    assert!(host.get_network_info().unwrap().is_dns_configured);

    let lines = [
        "nameserver 10.100.0.53",
        "search local.example.com lan",
        "options edns0",
    ];
    assert_eq!(get_resolv_conf_lines(), lines);
    assert_eq!(octelium_cleanup(), OCTELIUM_OK);
    assert_eq!(get_resolv_conf_lines(), lines);

    let other_host = TestHost::new();
    let other = new_tunnel(&other_host, "octelium-other");
    let mut other_spec = get_spec(&gw);
    other_spec.addresses = vec![("10.200.0.3/32".to_string(), String::new())];
    other_spec.cidr = ("10.120.0.0/16".to_string(), String::new());
    other_spec.dns_servers = vec!["10.120.0.53".to_string()];
    assert_eq!(other_spec.apply(other.id()), OCTELIUM_OK);
    let ev = other_host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert!(ev.message.contains("already managed"), "{ev:?}");
    assert!(!other_host.get_network_info().unwrap().is_dns_configured);
    assert_eq!(get_resolv_conf_lines(), lines);
    drop(other);

    std::fs::write("/etc/resolv.conf.tmp", "nameserver 192.0.2.54\n").unwrap();
    std::fs::rename("/etc/resolv.conf.tmp", RESOLV_CONF_PATH).unwrap();
    wait("the resolv.conf", || {
        get_resolv_conf_lines() == ["nameserver 10.100.0.53", "search local.example.com"]
    });

    append(RESOLV_CONF_PATH, "nameserver 192.0.2.55\n");
    wait("the resolv.conf", || {
        read_resolv_conf().contains("#<nameserver 192.0.2.55")
    });
    assert_eq!(
        get_resolv_conf_lines(),
        ["nameserver 10.100.0.53", "search local.example.com"]
    );

    drop(guard);
    assert_eq!(
        read_resolv_conf(),
        "nameserver 192.0.2.54\nnameserver 192.0.2.55\n"
    );
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_resolv_conf_mount() {
    let _ns = Namespace::new("resolv-conf-mount");
    std::fs::write("/etc/resolv.conf.mounted", RESOLV_CONF).unwrap();
    mount(
        "/etc/resolv.conf.mounted",
        RESOLV_CONF_PATH,
        "",
        libc::MS_BIND,
    );

    let rt = Runtime::new().unwrap();
    let gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    assert_eq!(get_spec(&gw).apply(guard.id()), OCTELIUM_OK);
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    assert_eq!(get_resolv_conf_lines()[0], "nameserver 10.100.0.53");

    drop(guard);
    assert_eq!(read_resolv_conf(), RESOLV_CONF);
    assert_eq!(
        std::fs::read_to_string("/etc/resolv.conf.mounted").unwrap(),
        RESOLV_CONF
    );
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_resolved() {
    let _ns = Namespace::new("resolved");
    add_resolved();

    let stub = "nameserver 127.0.0.53\n";
    std::fs::write(RESOLV_CONF_PATH, stub).unwrap();
    std::fs::remove_file("/etc/nsswitch.conf").unwrap();
    std::fs::write("/etc/nsswitch.conf", "hosts: files dns\n").unwrap();

    let get_servers = || run(&["resolvectl", "dns", DEVICE_NAME]);
    let failing = Path::new(RESOLVED_DIR).join("failing");

    let rt = Runtime::new().unwrap();
    let gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let mut spec = get_spec(&gw);
    spec.dns_mode = OCTELIUM_DNS_MODE_DEFAULT;

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    assert!(get_servers().ends_with("): 10.100.0.53\n"));
    assert_eq!(read_resolv_conf(), stub);

    run(&["resolvectl", "revert", DEVICE_NAME]);
    wait("the DNS", || {
        try_run(&["resolvectl", "dns", DEVICE_NAME])
            .is_ok_and(|ret| ret.ends_with("): 10.100.0.53\n"))
    });

    std::fs::write(&failing, "").unwrap();
    spec.dns_servers = vec!["10.100.0.54".to_string()];
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_CONNECTED, "{ev:?}");

    std::fs::remove_file(&failing).unwrap();
    host.wait_error(OCTELIUM_OK, TIMEOUT);
    assert!(get_servers().ends_with("): 10.100.0.54\n"));
    assert_eq!(read_resolv_conf(), stub);

    std::fs::write(RESOLV_CONF_PATH, RESOLV_CONF).unwrap();
    spec.dns_servers = vec!["10.100.0.53".to_string()];
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert!(ev.message.contains("is not used by"), "{ev:?}");
    assert_eq!(read_resolv_conf(), RESOLV_CONF);

    drop(guard);
    assert!(!has_link(DEVICE_NAME));
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_persistent_tun() {
    let _ns = Namespace::new("persistent-tun");
    run(&["ip", "tuntap", "add", "dev", DEVICE_NAME, "mode", "tun"]);
    run(&["ip", "addr", "add", "192.0.2.1/32", "dev", DEVICE_NAME]);
    let get_link = || run(&["ip", "addr", "show", "dev", DEVICE_NAME]);
    let link = get_link();

    let rt = Runtime::new().unwrap();
    let gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let mut spec = get_spec(&gw);

    for mode in [
        OCTELIUM_IMPLEMENTATION_MODE_TUN,
        OCTELIUM_IMPLEMENTATION_MODE_DEFAULT,
    ] {
        spec.implementation_mode = mode;
        let host = TestHost::new();
        let guard = new_tunnel(&host, DEVICE_NAME);
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        let ev = host.wait_state(OCTELIUM_STATE_FAILED, TIMEOUT);
        assert!(ev.message.contains("already exists"), "{ev:?}");

        drop(guard);
        assert_eq!(get_link(), link);
    }
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_update() {
    let _ns = Namespace::new("update");
    let get_routes = || run(&["ip", "route", "show", "dev", DEVICE_NAME]);

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));

    for mode in [
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL,
        OCTELIUM_IMPLEMENTATION_MODE_TUN,
    ] {
        let mut spec = get_spec(&gw);
        spec.implementation_mode = mode;
        spec.l3_mode = OCTELIUM_L3_MODE_V4;
        spec.addresses = vec![("10.200.0.2/8".to_string(), String::new())];

        let host = TestHost::new();
        let guard = new_tunnel(&host, DEVICE_NAME);
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

        let routes = get_routes();
        assert_eq!(routes.lines().count(), 1, "{routes}");
        assert!(routes.starts_with("10.100.0.0/16 "), "{routes}");
        check_native_exchange(&rt, &mut gw);

        run(&["ip", "route", "add", "10.101.0.0/16", "dev", "lo"]);
        spec.addresses = vec![("10.200.0.9/32".to_string(), String::new())];
        spec.cidr = ("10.101.0.0/16".to_string(), String::new());
        spec.dns_servers = vec!["10.102.0.53".to_string()];
        let revision = spec.apply_revision(guard.id());
        let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
        assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
        assert!(ev.revision < revision, "{ev:?}");

        let routes = get_routes();
        assert_eq!(routes.lines().count(), 1, "{routes}");
        assert!(routes.starts_with("10.102.0.53 "), "{routes}");
        let addrs = run(&["ip", "-4", "addr", "show", "dev", DEVICE_NAME]);
        assert!(addrs.contains("10.200.0.9/32"), "{addrs}");
        assert!(!addrs.contains("10.200.0.2"), "{addrs}");

        run(&["ip", "route", "del", "10.101.0.0/16", "dev", "lo"]);
        let ev = host.wait_revision(revision, TIMEOUT);
        assert_eq!(ev.state, OCTELIUM_STATE_CONNECTED, "{ev:?}");
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
        assert!(get_routes().contains("10.101.0.0/16 "));
    }
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_drift() {
    let _ns = Namespace::new("drift");

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    assert_eq!(get_spec(&gw).apply(guard.id()), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    let get_peer = || {
        let peers = run(&["wg", "show", DEVICE_NAME, "dump"]);
        let peer: Vec<String> = peers
            .lines()
            .last()
            .unwrap()
            .split('\t')
            .map(|s| s.to_string())
            .collect();
        [1, 3, 7].map(|idx| peer[idx].clone())
    };
    let peer = get_peer();
    assert_eq!(peer, ["(none)", "10.100.0.0/16", "30"]);

    std::fs::write("/run/psk", format!("{}\n", gw.public_key)).unwrap();
    for args in [
        &["allowed-ips", "10.101.0.0/16"][..],
        &["allowed-ips", "10.100.0.0/16,10.101.0.0/16"],
        &["persistent-keepalive", "0"],
        &["preshared-key", "/run/psk"],
    ] {
        let peer_args = ["wg", "set", DEVICE_NAME, "peer", &gw.public_key];
        run(&[&peer_args, args].concat());
        assert_ne!(get_peer(), peer);
        wait(&format!("{args:?}"), || get_peer() == peer);
    }
    check_native_exchange(&rt, &mut gw);
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_suspend() {
    let _ns = Namespace::new("suspend");

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let mut spec = get_spec(&gw);

    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    let tunnel = guard.id();

    assert_eq!(set_network_state(tunnel, false, ""), OCTELIUM_OK);
    let revision = spec.apply_revision(tunnel);
    let ev = host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(get_tx_bytes(), 0);

    assert_eq!(set_network_state(tunnel, true, "network-1"), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_native_exchange(&rt, &mut gw);
    assert!(get_tx_bytes() > 0);

    assert_eq!(set_network_state(tunnel, false, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);
    spec.gateways[0].cidrs.push("10.101.0.0/16".to_string());
    let revision = spec.apply_revision(tunnel);
    host.wait_revision(revision, TIMEOUT);

    let sock = std::net::UdpSocket::bind("10.200.0.2:0").unwrap();
    let _ = sock.send_to(b"hello", "10.100.1.1:5353");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(get_tx_bytes(), 0);
    assert_eq!(get_stats(tunnel).connected_gateways, 0);

    assert_eq!(set_network_state(tunnel, true, "network-1"), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_native_exchange(&rt, &mut gw);
    assert!(run(&["wg", "show", DEVICE_NAME, "allowed-ips"]).contains("10.101.0.0/16"));
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_cleanup() {
    let _ns = Namespace::new("cleanup");

    let get_marker = |pid: u32, started_at: &str| {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let pid_namespace: String = std::fs::read_link("/proc/self/ns/pid")
            .unwrap()
            .to_string_lossy()
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        format!(
            "liboctelium:{}:{pid_namespace}:{pid}:{started_at}:1",
            boot_id.trim()
        )
    };
    let add_link = |name: &str, typ: &str, alias: &str| {
        run(&["ip", "link", "add", name, "type", typ]);
        if !alias.is_empty() {
            run(&["ip", "link", "set", name, "alias", alias]);
        }
    };

    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
    let started_at = stat.split_whitespace().nth(21).unwrap();
    let marker = get_marker(child.id(), started_at);

    add_link(DEVICE_NAME, "wireguard", &marker);
    add_link("octelium-1", "wireguard", "");
    add_link("octelium-2", "wireguard", "octelium");
    add_link("octelium-3", "dummy", &marker);

    assert_eq!(octelium_cleanup(), OCTELIUM_OK, "{}", get_last_error());
    assert!(has_link(DEVICE_NAME));

    let rt = Runtime::new().unwrap();
    let gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let spec = get_spec(&gw);
    let host = TestHost::new();
    let guard = new_tunnel(&host, DEVICE_NAME);
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK);
    let ev = host.wait_state(OCTELIUM_STATE_FAILED, TIMEOUT);
    assert!(ev.message.contains("already exists"), "{ev:?}");

    child.kill().unwrap();
    child.wait().unwrap();

    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    assert_eq!(octelium_cleanup(), OCTELIUM_OK, "{}", get_last_error());
    for name in [DEVICE_NAME, "octelium-1", "octelium-2", "octelium-3"] {
        assert!(has_link(name), "{name}");
    }

    drop(guard);
    assert!(!has_link(DEVICE_NAME));

    add_link(DEVICE_NAME, "wireguard", &marker);
    assert_eq!(octelium_cleanup(), OCTELIUM_OK, "{}", get_last_error());
    assert!(!has_link(DEVICE_NAME));
    assert!(has_link("octelium-1"));
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn test_native_linux_without_ipv6() {
    let _ns = Namespace::new("without-ipv6");
    std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").unwrap();

    let rt = Runtime::new().unwrap();
    let mut gw = rt.block_on(new_gateway([2u8; 32], CLIENT_SECRET));
    let mut spec = get_spec(&gw);
    spec.dns_servers = vec!["fdee:100::53".to_string(), "10.100.0.53".to_string()];

    for mode in [
        OCTELIUM_IMPLEMENTATION_MODE_KERNEL,
        OCTELIUM_IMPLEMENTATION_MODE_TUN,
    ] {
        spec.implementation_mode = mode;

        let host = TestHost::new();
        let guard = new_tunnel(&host, DEVICE_NAME);

        spec.l3_mode = OCTELIUM_L3_MODE_V6;
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        let ev = host.wait_state(OCTELIUM_STATE_FAILED, TIMEOUT);
        assert_eq!(ev.error, OCTELIUM_ERR_UNSUPPORTED, "{ev:?}");
        assert!(!has_link(DEVICE_NAME));

        spec.l3_mode = OCTELIUM_L3_MODE_BOTH;
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
        check_native_exchange(&rt, &mut gw);

        let resolv_conf = std::fs::read_to_string(RESOLV_CONF_PATH).unwrap();
        assert!(!resolv_conf.contains("nameserver fdee"), "{resolv_conf}");
        assert!(
            resolv_conf.contains("nameserver 10.100.0.53"),
            "{resolv_conf}"
        );

        let addrs = || run(&["ip", "addr", "show", "dev", DEVICE_NAME]);
        spec.l3_mode = OCTELIUM_L3_MODE_V6;
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        let ev = host.wait_error(OCTELIUM_ERR_UNSUPPORTED, TIMEOUT);
        assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
        assert!(addrs().contains("10.200.0.2/32"));

        spec.l3_mode = OCTELIUM_L3_MODE_BOTH;
        let revision = spec.apply_revision(guard.id());
        let ev = host.wait_revision(revision, TIMEOUT);
        assert_eq!(ev.state, OCTELIUM_STATE_CONNECTED, "{ev:?}");
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
        assert!(!addrs().contains("fdee:200::2/128"));

        let set_disabled = |val: &str| {
            let path = format!("/proc/sys/net/ipv6/conf/{DEVICE_NAME}/disable_ipv6");
            std::fs::write(path, val).unwrap();
        };
        set_disabled("0");
        wait("the IPv6 address", || get_network_err().is_none());
        set_disabled("1");
        wait("the IPv4 address", || addrs().contains("10.200.0.2/32"));
        check_native_exchange(&rt, &mut gw);

        spec.dns_servers = vec!["fdee:100::53".to_string()];
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
        assert!(ev.message.contains("Could not set the DNS"), "{ev:?}");
        assert_eq!(ev.state, OCTELIUM_STATE_CONNECTED, "{ev:?}");
        assert!(!host.get_network_info().unwrap().is_dns_configured);
        assert_eq!(read_resolv_conf(), RESOLV_CONF);
        spec.dns_servers = vec!["fdee:100::53".to_string(), "10.100.0.53".to_string()];
    }
}
