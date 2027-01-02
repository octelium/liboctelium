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

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

use common::wg::*;
use common::*;
use octelium::abi::*;
use octelium::capi::octelium_cleanup;

const TIMEOUT: Duration = Duration::from_secs(90);

const DEVICE_NAME: &str = "octelium";
const DNS_SERVER: &str = "10.100.0.53";
const DNS_ANSWER: [u8; 4] = [10, 100, 7, 7];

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

fn run_powershell_checked(cmd: &str) -> String {
    run(&[
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!(
            "$ErrorActionPreference = 'Stop'; \
             try {{ {cmd} }} catch {{ \
             if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {{ \
             [Console]::Error.WriteLine($_); exit 1 }} }}; exit 0"
        ),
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

fn get_route_metric(prefix: &str) -> String {
    run_powershell(&format!(
        "(Get-NetRoute -InterfaceAlias {DEVICE_NAME} -DestinationPrefix {prefix}).RouteMetric"
    ))
}

fn get_route_interface(dst: &str) -> String {
    run_powershell(&format!(
        "(Find-NetRoute -RemoteIPAddress {dst} | Select-Object -First 1).InterfaceAlias"
    ))
}

fn get_rules() -> String {
    run_powershell_checked(
        "Get-DnsClientNrptRule | ForEach-Object { \"$($_.Namespace) $($_.NameServers)\" }",
    )
}

fn get_dns_servers() -> String {
    run_powershell(&format!(
        "(Get-DnsClientServerAddress -InterfaceAlias {DEVICE_NAME}).ServerAddresses"
    ))
}

fn wait(host: &TestHost, msg: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !f() {
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for {msg}: {:?}",
            host.get_logs()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn get_dns_reply(pkt: &[u8], qname: &[u8]) -> Option<Vec<u8>> {
    let is_query = pkt.len() > 40
        && pkt[0] == 0x45
        && pkt[9] == 17
        && pkt[16..20] == [10, 100, 0, 53]
        && pkt[22..24] == 53u16.to_be_bytes();
    if !is_query {
        return None;
    }

    let query = &pkt[28..];
    let question = query[12..].get(..qname.len() + 4)?;
    if !question[..qname.len()].eq_ignore_ascii_case(qname) {
        return None;
    }

    let is_ipv4 = question[qname.len()..qname.len() + 2] == [0, 1];

    let mut ret = query[..2].to_vec();
    ret.extend_from_slice(&[0x81, 0x80, 0, 1, 0, is_ipv4 as u8, 0, 0, 0, 0]);
    ret.extend_from_slice(question);
    if is_ipv4 {
        ret.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        ret.extend_from_slice(&DNS_ANSWER);
    }

    Some(get_ipv4_udp_packet_with_ports(
        [10, 100, 0, 53],
        53,
        pkt[12..16].try_into().unwrap(),
        u16::from_be_bytes([pkt[20], pkt[21]]),
        &ret,
    ))
}

fn check_dns_query(rt: &tokio::runtime::Runtime, gw: &mut Gateway, name: &str, qname: &str) {
    let mut labels: Vec<u8> = Vec::new();
    for label in qname.split('.') {
        labels.push(label.len() as u8);
        labels.extend_from_slice(label.as_bytes());
    }
    labels.push(0);

    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let host = name.to_string();
    std::thread::spawn(move || {
        let addrs = (host, 80).to_socket_addrs().map(|a| a.collect());
        let _ = tx.send(addrs.unwrap_or_default());
    });

    let addrs: Vec<SocketAddr> = rt.block_on(async {
        tokio::time::timeout(TIMEOUT, async {
            loop {
                tokio::select! {
                    ret = &mut rx => return ret.unwrap(),
                    Some(pkt) = gw.out_rx.recv() => {
                        if let Some(reply) = get_dns_reply(&pkt, &labels) {
                            gw.in_tx.send(reply).unwrap();
                        }
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("Timed out resolving {name}"))
    });

    let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
    assert_eq!(ips, [IpAddr::from(DNS_ANSWER)], "{name}");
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

    wait(&host, "the routes", || {
        let routes = get_routes();
        routes.contains("10.101.0.0/16")
            && !routes.contains("10.100.0.0/16")
            && !routes.contains("fdee:100::/64")
    });
    wait(&host, "the DNS", || {
        !get_rules().contains(DNS_SERVER)
            && host
                .get_network_info()
                .is_some_and(|i| !i.is_dns_configured)
    });

    spec.cidr = ("10.100.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    wait(&host, "the DNS", || {
        get_rules().contains(&format!(". {DNS_SERVER}")) && get_dns_servers().contains(DNS_SERVER)
    });
    check_dns_query(&rt, &mut gw, "www.example.org", "www.example.org");

    drop(guard);

    assert!(!get_rules().contains(DNS_SERVER));
    let name = run_powershell_checked(&format!("(Get-NetAdapter -Name {DEVICE_NAME}).Name"));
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
#[ignore = "requires an administrator and wintun.dll"]
fn test_native_windows_sync() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));
    let spec = get_native_config_spec(&gw, client_secret);

    let host = TestHost::new();
    let guard = host.new_tunnel_with_opts(&host.get_native_opts());
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    let get_syncs = || {
        host.get_logs()
            .iter()
            .filter(|l| l.contains("has been modified"))
            .count()
    };

    std::thread::sleep(Duration::from_secs(3));
    let syncs = get_syncs();
    assert!(syncs <= 1, "{:?}", host.get_logs());

    for (i, (cmd, is_restored)) in [
        (
            "Remove-NetRoute -DestinationPrefix 10.100.0.0/16",
            (|| get_routes().contains("10.100.0.0/16")) as fn() -> bool,
        ),
        ("Remove-NetIPAddress -IPAddress 10.200.0.2", || {
            get_addresses().contains("10.200.0.2/32")
        }),
        (
            "Set-NetIPInterface -AddressFamily IPv4 -NlMtuBytes 1400 -InterfaceMetric 50",
            || get_mtu("IPv4") == "1300",
        ),
        (
            "Set-NetRoute -DestinationPrefix 10.100.0.0/16 -RouteMetric 50",
            || get_route_metric("10.100.0.0/16") == "0",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        run_powershell_checked(&format!(
            "{cmd} -InterfaceAlias {DEVICE_NAME} -Confirm:$false"
        ));
        wait(&host, cmd, || get_syncs() > syncs + i && is_restored());
    }

    check_native_exchange(&rt, &mut gw);
}

#[test]
#[ignore = "requires an administrator and wintun.dll"]
fn test_native_windows_conflict() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let gw = rt.block_on(new_gateway([2u8; 32], client_secret));
    let mut spec = get_native_config_spec(&gw, client_secret);

    let host = TestHost::new();
    let guard = host.new_tunnel_with_opts(&host.get_native_opts());
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    let other = TestHost::new();
    let other_guard = other.new_tunnel_with_opts(&octelium_tunnel_opts_t {
        device_name: c"octelium-2".as_ptr(),
        ..other.get_native_opts()
    });

    spec.addresses = vec![("10.200.0.3/32".to_string(), "fdee:200::3/128".to_string())];
    assert_eq!(
        spec.apply(other_guard.id()),
        OCTELIUM_OK,
        "{}",
        get_last_error()
    );
    let ev = other.wait_state(OCTELIUM_STATE_FAILED, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_ERR_PLATFORM, "{ev:?}");
    assert!(
        ev.message
            .contains(&format!("belongs to the device: {DEVICE_NAME}")),
        "{ev:?}"
    );

    spec.cidr = ("10.110.0.0/16".to_string(), "fdee:110::/64".to_string());
    spec.dns_servers = vec!["10.110.0.53".to_string()];
    let revision = spec.apply_revision(other_guard.id());
    let ev = other.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_ERR_PLATFORM, "{ev:?}");
    assert!(ev.message.contains("another tunnel"), "{ev:?}");

    let rules = get_rules();
    assert!(rules.contains(DNS_SERVER), "{rules}");
    assert!(!rules.contains("10.110.0.53"), "{rules}");

    drop(guard);
    assert_eq!(octelium_cleanup(), OCTELIUM_OK, "{}", get_last_error());
    assert!(!get_rules().contains(DNS_SERVER));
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
