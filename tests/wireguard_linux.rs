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

//! The interoperability tests against the WireGuard implementation of the Linux
//! kernel. They require CAP_NET_ADMIN and they are supposed to run within a
//! dedicated network namespace, e.g.
//! `unshare -rn cargo test --test wireguard_linux -- --ignored`.

#![cfg(target_os = "linux")]

mod common;

use std::collections::HashSet;
use std::io::Write;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::Engine;

use common::wg::*;
use common::*;
use octelium::abi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

const DEVICE_NAME: &str = "wg-gw";

// The preshared key that is derived from the root key 0..31 and the Gateway ID
// a7k2m9qx.
const PRESHARED_KEY: &str = "nnzv9VOjqvIyYUY8kpnn/LjmeSCDuLt/9sqxArcQKvY=";

fn run(args: &[&str], stdin: &str) {
    let mut cmd = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("Could not run {}: {e}", args[0]));
    cmd.stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();

    let out = cmd.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "requires CAP_NET_ADMIN within a dedicated network namespace"]
fn test_wireguard_linux() {
    let client_secret = [1u8; 32];
    let gw_secret = [2u8; 32];
    let port = free_port();

    run(&["ip", "link", "set", "lo", "up"], "");
    run(&["ip", "link", "add", DEVICE_NAME, "type", "wireguard"], "");
    run(
        &[
            "wg",
            "set",
            DEVICE_NAME,
            "listen-port",
            &port.to_string(),
            "private-key",
            "/dev/stdin",
        ],
        &base64::engine::general_purpose::STANDARD.encode(gw_secret),
    );
    run(
        &[
            "wg",
            "set",
            DEVICE_NAME,
            "peer",
            &get_public_key(client_secret),
            "allowed-ips",
            "10.200.0.0/16",
            "preshared-key",
            "/dev/stdin",
        ],
        PRESHARED_KEY,
    );
    run(
        &["ip", "addr", "add", "10.100.1.1/32", "dev", DEVICE_NAME],
        "",
    );
    run(&["ip", "link", "set", DEVICE_NAME, "up"], "");
    run(
        &["ip", "route", "add", "10.200.0.0/16", "dev", DEVICE_NAME],
        "",
    );

    let host = TestHost::new();
    let tun = TunPair::new();
    host.tun_fd.store(tun.fd(), Ordering::SeqCst);
    let guard = host.new_tunnel();

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "a7k2m9qx".to_string(),
            hostname: String::new(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.1.0/24".to_string()],
            wireguard: Some((get_public_key(gw_secret), port as i32)),
            use_preshared_key: true,
            quicv0: None,
        }],
    );
    spec.key = Some(client_secret);
    spec.preshared_key_root = (0..32).collect();
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());

    let sock = UdpSocket::bind("10.100.1.1:5353").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();

    // The packets of the same size are sent by a single system call.
    let payloads: HashSet<Vec<u8>> = (0..64u8)
        .map(|i| vec![i; if i < 48 { 1200 } else { 1 + i as usize }])
        .collect();

    for id in ["", "network-2"] {
        assert_eq!(set_network_state(guard.id(), true, id), OCTELIUM_OK);

        let started_at = Instant::now();
        let mut received = HashSet::new();
        let mut buf = [0u8; 2048];

        while received != payloads {
            assert!(started_at.elapsed() < TIMEOUT, "{}", received.len());

            for payload in payloads.difference(&received) {
                tun.send(&get_ipv4_udp_packet(
                    [10, 200, 0, 2],
                    [10, 100, 1, 1],
                    payload,
                ));
            }

            while let Ok(n) = sock.recv(&mut buf) {
                received.insert(buf[..n].to_vec());
            }
        }

        // No handshake has been retried.
        assert!(started_at.elapsed() < Duration::from_secs(4));

        for payload in &payloads {
            let is_reply =
                |pkt: &[u8]| is_ipv4_udp_packet(pkt, [10, 100, 1, 1], [10, 200, 0, 2], payload);
            sock.send_to(payload, "10.200.0.2:5353").unwrap();
            assert!(tun.wait_recv_with(is_reply, TIMEOUT), "{}", payload.len());
        }
    }

    assert_eq!(get_stats(guard.id()).connected_gateways, 1);
}
