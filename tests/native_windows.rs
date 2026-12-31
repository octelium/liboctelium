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

#![cfg(windows)]

mod common;

use std::net::ToSocketAddrs;
use std::process::Command;
use std::time::{Duration, Instant};

use common::wg::*;
use common::*;
use octelium::abi::*;
use octelium::capi::octelium_cleanup;

const TIMEOUT: Duration = Duration::from_secs(20);

const DEVICE_NAME: &str = "octelium";
const DNS_SERVER: &str = "10.100.0.53";

const NRPT_PATH: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

fn run(args: &[&str]) -> String {
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_powershell(cmd: &str) -> String {
    run(&[
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!("$ErrorActionPreference = 'SilentlyContinue'; {cmd}; exit 0"),
    ])
}

fn get_mtu(family: &str) -> String {
    run_powershell(&format!(
        "(Get-NetIPInterface -InterfaceAlias {DEVICE_NAME} -AddressFamily {family}).NlMtu"
    ))
}

fn get_addresses() -> String {
    run_powershell(&format!(
        "Get-NetIPAddress -InterfaceAlias {DEVICE_NAME} | \
         ForEach-Object {{ \"$($_.IPAddress)/$($_.PrefixLength) $($_.AddressState)\" }}"
    ))
}

fn get_routes() -> String {
    run_powershell(&format!(
        "(Get-NetRoute -InterfaceAlias {DEVICE_NAME}).DestinationPrefix"
    ))
}

fn get_route_interface(dst: &str) -> String {
    run_powershell(&format!(
        "(Find-NetRoute -RemoteIPAddress {dst} | Select-Object -First 1).InterfaceAlias"
    ))
}

fn get_rules() -> String {
    run_powershell(
        "Get-DnsClientNrptRule | ForEach-Object { \"$($_.Namespace) $($_.NameServers)\" }",
    )
}

fn get_dns_servers() -> String {
    run_powershell(&format!(
        "(Get-DnsClientServerAddress -InterfaceAlias {DEVICE_NAME}).ServerAddresses"
    ))
}

fn wait(msg: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !f() {
        assert!(Instant::now() < deadline, "Timed out waiting for {msg}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check_dns_query(rt: &tokio::runtime::Runtime, gw: &mut Gateway, name: &str, qname: &str) {
    let mut suffix: Vec<u8> = Vec::new();
    for label in qname.split('.') {
        suffix.push(label.len() as u8);
        suffix.extend_from_slice(label.as_bytes());
    }
    suffix.push(0);

    let host = name.to_string();
    std::thread::spawn(move || {
        let _ = (host, 80).to_socket_addrs();
    });

    let is_received = rt.block_on(async {
        tokio::time::timeout(TIMEOUT, async {
            while let Some(pkt) = gw.out_rx.recv().await {
                let is_query = pkt.len() > 28
                    && pkt[0] >> 4 == 4
                    && pkt[9] == 17
                    && pkt[16..20] == [10, 100, 0, 53]
                    && pkt[22..24] == 53u16.to_be_bytes()
                    && pkt
                        .to_ascii_lowercase()
                        .windows(suffix.len())
                        .any(|w| w == suffix);
                if is_query {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    });
    assert!(is_received, "Timed out waiting for the DNS query of {name}");
}

#[test]
#[ignore = "requires an administrator and wintun.dll"]
fn test_native_windows() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let host = TestHost::new();
    let guard = host.new_tunnel_with_opts(&host.get_native_opts());
    let tunnel = guard.id();

    let mut spec = get_native_config_spec(&gw, client_secret);
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    assert!(host.network_configs.lock().unwrap().is_empty());

    let info = host.get_network_info().unwrap();
    assert_eq!(info.device_name, DEVICE_NAME);
    assert_eq!(info.mtu, 1300);
    assert!(info.is_dns_configured, "{:?}", host.get_logs());

    assert_eq!(get_mtu("IPv4"), "1300");
    assert_eq!(get_mtu("IPv6"), "1300");

    let addrs = get_addresses();
    assert!(addrs.contains("10.200.0.2/32 Preferred"), "{addrs}");
    assert!(addrs.contains("fdee:200::2/128 Preferred"), "{addrs}");

    assert_eq!(get_route_interface("10.100.1.1"), DEVICE_NAME);
    assert_eq!(get_route_interface("fdee:100::1"), DEVICE_NAME);

    let rules = get_rules();
    assert!(
        rules.contains(&format!(".local.example.com {DNS_SERVER}")),
        "{rules} {:?}",
        host.get_logs()
    );
    assert!(!get_dns_servers().contains(DNS_SERVER));

    check_native_exchange(&rt, &mut gw);

    check_dns_query(
        &rt,
        &mut gw,
        "svc-1.local.example.com",
        "svc-1.local.example.com",
    );
    check_dns_query(&rt, &mut gw, "svc-2", "svc-2.local.example.com");

    // Updating the routes replaces the stale ones.
    spec.cidr = ("10.101.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_DISABLED;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    wait("the routes", || {
        let routes = get_routes();
        routes.contains("10.101.0.0/16")
            && !routes.contains("10.100.0.0/16")
            && !routes.contains("fdee:100::/64")
    });
    wait("the DNS", || {
        !get_rules().contains(DNS_SERVER)
            && host
                .get_network_info()
                .is_some_and(|i| !i.is_dns_configured)
    });

    spec.cidr = ("10.100.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait("the DNS", || {
        get_rules().contains(&format!(". {DNS_SERVER}")) && get_dns_servers().contains(DNS_SERVER)
    });
    check_dns_query(&rt, &mut gw, "www.example.org", "www.example.org");

    drop(guard);

    assert!(!get_rules().contains(DNS_SERVER));
    let name = run_powershell(&format!("(Get-NetAdapter -Name {DEVICE_NAME}).Name"));
    assert_eq!(name, "");
}

#[test]
#[ignore = "requires an administrator and wintun.dll"]
fn test_native_windows_recreate() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));
    let spec = get_native_config_spec(&gw, client_secret);

    for _ in 0..3 {
        let host = TestHost::new();
        let guard = host.new_tunnel_with_opts(&host.get_native_opts());
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
        assert_eq!(host.get_network_info().unwrap().device_name, DEVICE_NAME);
        check_native_exchange(&rt, &mut gw);
    }
}

#[test]
#[ignore = "requires an administrator"]
fn test_native_windows_cleanup() {
    let set_rule = |id: &str, comment: &str| {
        run(&[
            "reg",
            "add",
            &format!(r"{NRPT_PATH}\{id}"),
            "/v",
            "Comment",
            "/t",
            "REG_SZ",
            "/d",
            comment,
            "/f",
        ]);
    };
    let has_rule = |id: &str| {
        Command::new("reg")
            .args(["query", &format!(r"{NRPT_PATH}\{id}")])
            .output()
            .unwrap()
            .status
            .success()
    };

    let stale = "{00000000-0000-0000-0000-0c7e11000001}";
    let other = "{00000000-0000-0000-0000-0c7e11000002}";
    set_rule(stale, "liboctelium:4294967292:1");
    set_rule(other, "liboctelium-test");

    let ret = octelium_cleanup();
    let state = (has_rule(stale), has_rule(other));
    for id in [stale, other] {
        let _ = Command::new("reg")
            .args(["delete", &format!(r"{NRPT_PATH}\{id}"), "/f"])
            .output();
    }

    assert_eq!(ret, OCTELIUM_OK, "{}", get_last_error());
    assert_eq!(state, (false, true));
}

#[test]
fn test_native_windows_device_name() {
    let host = TestHost::new();
    let mut tunnel = 0;

    let ret = unsafe {
        octelium::capi::octelium_tunnel_new(
            OCTELIUM_ABI_VERSION,
            &octelium_tunnel_opts_t {
                device_name: c"octelium%d".as_ptr(),
                ..host.get_native_opts()
            },
            &mut tunnel,
        )
    };
    assert_eq!(ret, OCTELIUM_ERR_INVALID_ARGUMENT);
    assert!(
        get_last_error().contains("Invalid device name"),
        "{}",
        get_last_error()
    );
}
