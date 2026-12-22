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

//! The native platform tests create a real TUN device. They require
//! CAP_NET_ADMIN and they are supposed to run within a dedicated network
//! namespace, e.g. `unshare -rn cargo test --test native_linux -- --ignored`.

#![cfg(target_os = "linux")]

mod common;

use std::net::UdpSocket;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::wg::*;
use common::*;
use octelium::abi::*;
use octelium::capi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

const DEVICE_NAME: &str = "octelium-test";

fn run(args: &[&str]) -> String {
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "requires CAP_NET_ADMIN within a dedicated network namespace"]
fn test_native_linux() {
    run(&["ip", "link", "set", "lo", "up"]);

    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let host = TestHost::new();

    let device_name = std::ffi::CString::new(DEVICE_NAME).unwrap();
    let opts = octelium_tunnel_opts_t {
        platform: OCTELIUM_PLATFORM_NATIVE,
        device_name: device_name.as_ptr(),
        ..host.get_opts()
    };

    let mut tunnel = 0;
    assert_eq!(
        unsafe { octelium_tunnel_new(OCTELIUM_ABI_VERSION, &opts, &mut tunnel) },
        OCTELIUM_OK,
        "{}",
        get_last_error()
    );
    host.tunnel.store(tunnel, Ordering::SeqCst);
    let guard = TunnelGuard(tunnel);

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "gw-1".to_string(),
            hostname: String::new(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.0.0/16".to_string()],
            wireguard: Some((gw.public_key.clone(), gw.port as i32)),
            use_preshared_key: false,
            quicv0: None,
        }],
    );
    spec.key = Some(client_secret);
    spec.mtu = 1300;

    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    assert!(host.network_configs.lock().unwrap().is_empty());

    let link = run(&["ip", "-o", "link", "show", "dev", DEVICE_NAME]);
    assert!(link.contains("mtu 1300"), "{link}");
    assert!(link.contains(",UP"), "{link}");

    let addrs = run(&["ip", "-o", "addr", "show", "dev", DEVICE_NAME]);
    assert!(addrs.contains("10.200.0.2/32"), "{addrs}");
    assert!(addrs.contains("fdee:200::2/128"), "{addrs}");

    let routes = run(&["ip", "route", "show", "dev", DEVICE_NAME]);
    assert!(routes.contains("10.100.0.0/16"), "{routes}");

    let routes = run(&["ip", "-6", "route", "show", "dev", DEVICE_NAME]);
    assert!(routes.contains("fdee:100::/64"), "{routes}");

    // A real UDP packet routed by the kernel via the tunnel interface.
    let sock = UdpSocket::bind("10.200.0.2:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = sock.local_addr().unwrap().port();

    let mut got = None;
    for _ in 0..20 {
        sock.send_to(b"hello", "10.100.1.1:5353").unwrap();
        got = rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(500), gw.out_rx.recv())
                .await
                .ok()
                .flatten()
        });
        if got.is_some() {
            break;
        }
    }

    let got = got.expect("Timed out waiting for the packet at the gw");
    assert_eq!(&got[16..20], &[10, 100, 1, 1]);
    assert_eq!(&got[got.len() - 5..], b"hello");

    let reply =
        get_ipv4_udp_packet_with_ports([10, 100, 1, 1], 5353, [10, 200, 0, 2], port, b"world");
    let mut buf = [0u8; 64];
    let n = (0..20)
        .find_map(|_| {
            gw.in_tx.send(reply.clone()).unwrap();
            sock.recv(&mut buf).ok()
        })
        .expect("Timed out waiting for the reply");
    assert_eq!(&buf[..n], b"world");

    // Updating the routes replaces the stale ones.
    spec.cidr = ("10.101.0.0/16".to_string(), String::new());
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let routes = run(&["ip", "route", "show", "dev", DEVICE_NAME]);
        if routes.contains("10.101.0.0/16") && !routes.contains("10.100.0.0/16") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{routes}");
        std::thread::sleep(Duration::from_millis(20));
    }

    let routes = run(&["ip", "-6", "route", "show", "dev", DEVICE_NAME]);
    assert!(!routes.contains("fdee:100::/64"), "{routes}");

    drop(guard);

    let out = Command::new("ip")
        .args(["link", "show", "dev", DEVICE_NAME])
        .output()
        .unwrap();
    assert!(!out.status.success());
}
