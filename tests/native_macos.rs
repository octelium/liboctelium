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

//! The native platform tests create a real utun interface and they set the
//! routes and the DNS of the machine. They require root, e.g.
//! `make test-native`.

#![cfg(target_os = "macos")]

mod common;

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::wg::*;
use common::*;
use octelium::abi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

const SEARCH_DOMAIN: &str = "local.example.com";
const DNS_SERVER: &str = "10.100.0.53";

fn run(args: &[&str]) -> String {
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn show_dns(device_name: &str) -> String {
    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!("show State:/Network/Service/octelium-{device_name}/DNS\nquit\n").as_bytes(),
        )
        .unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

fn get_route_interface(family: &str, dst: &str) -> String {
    let out = Command::new("route")
        .args(["-n", "get", family, dst])
        .output()
        .unwrap();

    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_string))
        .unwrap_or_default()
}

fn wait(msg: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !f() {
        assert!(Instant::now() < deadline, "Timed out waiting for {msg}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires root"]
fn test_native_macos() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let host = TestHost::new();
    let guard = host.new_tunnel_with_opts(&octelium_tunnel_opts_t {
        platform: OCTELIUM_PLATFORM_NATIVE,
        ..host.get_opts()
    });
    let tunnel = guard.id();

    let mut spec = get_native_config_spec(&gw, client_secret);
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    assert!(host.network_configs.lock().unwrap().is_empty());

    let info = host.get_network_info().unwrap();
    assert!(info.device_name.starts_with("utun"), "{info:?}");
    assert_eq!(info.mtu, 1300);
    assert!(info.is_dns_configured, "{:?}", host.get_logs());

    let name = info.device_name.as_str();

    let link = run(&["ifconfig", name]);
    assert!(link.contains("mtu 1300"), "{link}");
    assert!(link.contains("<UP,"), "{link}");
    assert!(link.contains("inet 10.200.0.2 "), "{link}");
    assert!(link.contains("inet6 fdee:200::2 "), "{link}");

    assert_eq!(get_route_interface("-inet", "10.100.1.1"), name);
    assert_eq!(get_route_interface("-inet6", "fdee:100::1"), name);

    let dns = show_dns(name);
    assert!(dns.contains(DNS_SERVER), "{dns}");
    assert!(dns.contains(SEARCH_DOMAIN), "{dns}");
    wait("the resolver", || {
        let ret = run(&["scutil", "--dns"]);
        ret.contains(DNS_SERVER) && ret.contains(SEARCH_DOMAIN)
    });

    check_native_exchange(&rt, &mut gw);

    // Updating the routes replaces the stale ones.
    spec.cidr = ("10.101.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_DISABLED;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    wait("the routes", || {
        get_route_interface("-inet", "10.101.0.1") == name
            && get_route_interface("-inet", "10.100.1.1") != name
            && get_route_interface("-inet6", "fdee:100::1") != name
    });
    wait("the DNS", || {
        !show_dns(name).contains(DNS_SERVER)
            && host
                .get_network_info()
                .is_some_and(|i| !i.is_dns_configured)
    });

    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait("the resolver", || {
        run(&["scutil", "--dns"]).contains(DNS_SERVER)
    });

    // The route of another interface is not used.
    let route = ["-inet", "10.102.0.0/16", "-interface", "lo0"];
    run(&[&["route", "-n", "add"], &route[..]].concat());
    spec.cidr = ("10.102.0.0/16".to_string(), String::new());
    let revision = spec.apply_revision(tunnel);
    let ev = host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert!(ev.message.contains("belongs to the device: lo0"), "{ev:?}");
    assert!(ev.revision < revision);

    run(&[&["route", "-n", "delete"], &route[..]].concat());
    let ev = host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");

    drop(guard);

    wait("the DNS", || {
        !run(&["scutil", "--dns"]).contains(DNS_SERVER) && !show_dns(name).contains(DNS_SERVER)
    });
    assert!(
        !Command::new("ifconfig")
            .arg(name)
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn test_native_macos_device_name() {
    let host = TestHost::new();
    let mut tunnel = 0;

    let ret = unsafe {
        octelium::capi::octelium_tunnel_new(
            OCTELIUM_ABI_VERSION,
            &octelium_tunnel_opts_t {
                platform: OCTELIUM_PLATFORM_NATIVE,
                device_name: c"octelium".as_ptr(),
                ..host.get_opts()
            },
            &mut tunnel,
        )
    };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);
    assert!(get_last_error().contains("utunN"), "{}", get_last_error());
}
