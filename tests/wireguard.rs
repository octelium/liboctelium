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

use std::net::UdpSocket;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::wg::*;
use common::*;
use octelium::abi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

fn get_gateway_spec(id: &str, gw: &Gateway, cidrs: &[&str]) -> GatewaySpec {
    GatewaySpec {
        id: id.to_string(),
        hostname: String::new(),
        addresses: vec!["127.0.0.1".to_string()],
        cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        wireguard: Some((gw.public_key.clone(), gw.port as i32)),
        use_preshared_key: false,
        quicv0: None,
    }
}

// check_exchange exchanges a packet in both directions. Packets can be lost
// while the transport is being rebound, hence every direction is retried.
fn check_exchange(
    rt: &tokio::runtime::Runtime,
    tun: &TunPair,
    gw: &mut Gateway,
    dst: [u8; 4],
    payload: &[u8],
) {
    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], dst, payload);
    assert!(
        (0..20).any(|_| {
            tun.send(&pkt);
            rt.block_on(wait_gw_recv(gw, &pkt, Duration::from_millis(500)))
        }),
        "Timed out waiting for the packet at the gw"
    );

    let pkt = get_ipv4_udp_packet(dst, [10, 200, 0, 2], payload);
    assert!(
        (0..20).any(|_| {
            gw.in_tx.send(pkt.clone()).unwrap();
            tun.wait_recv(&pkt, Duration::from_millis(500))
        }),
        "Timed out waiting for the packet from the gw"
    );
}

#[test]
fn test_wireguard() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let client_secret = [1u8; 32];
    let mut gw1 = rt.block_on(new_gateway([2u8; 32], client_secret));
    let mut gw2 = rt.block_on(new_gateway([3u8; 32], client_secret));

    let host = TestHost::new();
    let tun = TunPair::new();
    host.set_tun(&tun);

    let guard = host.new_tunnel();
    let tunnel = guard.id();

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw1, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);

    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    let cfgs = host.wait_network_configs(1, TIMEOUT);
    assert_eq!(cfgs.len(), 1);
    assert_eq!(cfgs[0].generation, 1);
    assert_eq!(cfgs[0].addresses, vec!["10.200.0.2/32", "fdee:200::2/128"]);
    assert_eq!(cfgs[0].routes, vec!["10.100.0.0/16", "fdee:100::/64"]);
    assert!(cfgs[0].has_dns);
    assert_eq!(cfgs[0].dns_servers, vec!["10.100.0.53"]);
    assert_eq!(cfgs[0].search_domains, vec!["local.example.com"]);
    assert_eq!(cfgs[0].match_domains, vec!["local.example.com"]);
    assert!(!cfgs[0].match_all_domains);
    assert_eq!(cfgs[0].mtu, 1280);

    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"hello");
    assert!(!host.protected.lock().unwrap().is_empty());

    let deadline = std::time::Instant::now() + TIMEOUT;
    while get_stats(tunnel).rx_packets == 0 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    let st = get_stats(tunnel);
    assert_eq!(st.state, OCTELIUM_STATE_CONNECTED);
    assert_eq!(st.gateways, 1);
    assert_eq!(st.connected_gateways, 1);
    assert!(st.tx_packets >= 1);

    // Adding a Gateway does not reconfigure the network interface.
    spec.gateways
        .push(get_gateway_spec("gw-2", &gw2, &["10.100.2.0/24"]));
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    check_exchange(&rt, &tun, &mut gw2, [10, 100, 2, 1], b"gw-2");
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"gw-1");
    assert_eq!(host.network_configs.lock().unwrap().len(), 1);

    // Changing the network rebinds the device.
    assert_eq!(set_network_state(tunnel, true, "network-2"), OCTELIUM_OK);
    check_exchange(
        &rt,
        &tun,
        &mut gw1,
        [10, 100, 1, 1],
        b"after network change",
    );

    assert_eq!(set_network_state(tunnel, false, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);

    assert_eq!(set_network_state(tunnel, true, "network-3"), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw2, [10, 100, 2, 1], b"after network loss");

    // Updating the DNS reconfigures the network interface with a new TUN fd.
    let tun2 = TunPair::new();
    host.set_tun(&tun2);

    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    spec.gateways.remove(1);
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    let cfgs = host.wait_network_configs(2, TIMEOUT);
    assert_eq!(cfgs[1].generation, 2);
    assert!(cfgs[1].match_all_domains);
    assert!(cfgs[1].match_domains.is_empty());

    check_exchange(&rt, &tun2, &mut gw1, [10, 100, 1, 1], b"new tun");

    // The removed Gateway is no longer routed.
    tun2.send(&get_ipv4_udp_packet(
        [10, 200, 0, 2],
        [10, 100, 2, 1],
        b"dropped",
    ));
    assert!(!rt.block_on(wait_gw_recv(
        &mut gw2,
        &get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 2, 1], b"dropped"),
        Duration::from_millis(500)
    )));

    drop(guard);

    let n = host.events.lock().unwrap().len();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.events.lock().unwrap().len(), n);

    assert_eq!(set_network_state(tunnel, true, "x"), OCTELIUM_ERR_NOT_FOUND);

    let logs = host.get_logs();
    assert!(logs.iter().any(|l| l.contains("WireGuard")), "{logs:?}");
}

struct TestTunnel {
    host: std::sync::Arc<TestHost>,
    tun: TunPair,
    guard: TunnelGuard,
}

fn new_test_tunnel() -> TestTunnel {
    let host = TestHost::new();
    let tun = TunPair::new();
    host.set_tun(&tun);
    let guard = host.new_tunnel();

    TestTunnel { host, tun, guard }
}

// test_wireguard_preshared_key uses the preshared key that is derived from the
// root key 0..31 and the Gateway ID a7k2m9qx.
#[test]
fn test_wireguard_preshared_key() {
    const PRESHARED_KEY: [u8; 32] = [
        0x9e, 0x7c, 0xef, 0xf5, 0x53, 0xa3, 0xaa, 0xf2, 0x32, 0x61, 0x46, 0x3c, 0x92, 0x99, 0xe7,
        0xfc, 0xb8, 0xe6, 0x79, 0x20, 0x83, 0xb8, 0xbb, 0x7f, 0xf6, 0xca, 0xb1, 0x02, 0xb7, 0x10,
        0x2a, 0xf6,
    ];

    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway_with_opts(
        [2u8; 32],
        client_secret,
        Some(PRESHARED_KEY),
        free_port(),
    ));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("a7k2m9qx", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    spec.preshared_key_root = (0..32).collect();
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);

    // The Gateway does not use the preshared key according to its info.
    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], b"no psk");
    t.host.wait_revision(1, TIMEOUT);
    t.tun.send(&pkt);
    assert!(!rt.block_on(wait_gw_recv(&mut gw, &pkt, Duration::from_millis(500))));
    let st = get_stats(t.guard.id());
    assert_eq!(st.connected_gateways, 0);
    assert_eq!(st.state, OCTELIUM_STATE_CONNECTING);

    spec.gateways[0].use_preshared_key = true;
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    check_exchange(&rt, &t.tun, &mut gw, [10, 100, 1, 1], b"psk");
    assert_eq!(get_stats(t.guard.id()).connected_gateways, 1);
}

// test_wireguard_endpoints checks that the other addresses of the Gateway are
// used whenever the first ones are not reachable.
#[test]
fn test_wireguard_endpoints() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    // The first address accepts the packets without ever replying.
    let _blackhole = std::net::UdpSocket::bind(("127.0.0.2", gw.port)).ok();

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    spec.gateways[0].addresses = vec![
        "0.0.0.0".to_string(),
        "127.0.0.2".to_string(),
        "127.0.0.1".to_string(),
    ];
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);

    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], b"queued");
    t.tun.send(&pkt);
    assert!(rt.block_on(wait_gw_recv(&mut gw, &pkt, Duration::from_secs(20))));
    check_exchange(&rt, &t.tun, &mut gw, [10, 100, 1, 1], b"hello");
}

// test_wireguard_unreachable checks that an unreachable Gateway is reported
// and that the tunnel recovers once the host reports the network again.
#[test]
fn test_wireguard_unreachable() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let port = free_port();

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "gw-1".to_string(),
            hostname: String::new(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.1.0/24".to_string()],
            wireguard: Some((get_public_key([2u8; 32]), port as i32)),
            use_preshared_key: false,
            quicv0: None,
        }],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);

    let ev = t
        .host
        .wait_error(OCTELIUM_ERR_TRANSPORT, Duration::from_secs(25));
    assert_eq!(ev.state, OCTELIUM_STATE_CONNECTING, "{ev:?}");

    let mut gw = rt.block_on(new_gateway_with_opts([2u8; 32], client_secret, None, port));

    let deadline = std::time::Instant::now() + TIMEOUT;
    while get_stats(t.guard.id()).connected_gateways == 0 {
        assert!(std::time::Instant::now() < deadline);
        assert_eq!(set_network_state(t.guard.id(), true, ""), OCTELIUM_OK);
        std::thread::sleep(Duration::from_millis(100));
    }
    t.host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &t.tun, &mut gw, [10, 100, 1, 1], b"hello");
}

// test_wireguard_source checks that a Gateway cannot send the packets of the
// CIDRs of the other ones.
#[test]
fn test_wireguard_source() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw1 = rt.block_on(new_gateway([2u8; 32], client_secret));
    let gw2 = rt.block_on(new_gateway([3u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![
            get_gateway_spec("gw-1", &gw1, &["10.100.0.0/16"]),
            get_gateway_spec("gw-2", &gw2, &["10.100.2.0/24"]),
        ],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    check_exchange(&rt, &t.tun, &mut gw1, [10, 100, 1, 1], b"hello");

    let dropped = get_stats(t.guard.id()).rx_dropped_packets;
    let pkt = get_ipv4_udp_packet([10, 100, 2, 1], [10, 200, 0, 2], b"spoofed");
    gw1.in_tx.send(pkt.clone()).unwrap();
    assert!(!t.tun.wait_recv(&pkt, Duration::from_millis(500)));
    assert!(get_stats(t.guard.id()).rx_dropped_packets > dropped);
}

// test_wireguard_tun_failure checks that the network interface is applied
// again once it is closed by the OS.
#[cfg(unix)]
#[test]
fn test_wireguard_tun_failure() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    check_exchange(&rt, &t.tun, &mut gw, [10, 100, 1, 1], b"hello");

    let tun2 = TunPair::new();
    t.host.set_tun(&tun2);
    t.tun.send(b"");

    let cfgs = t.host.wait_network_configs(2, TIMEOUT);
    assert_eq!(cfgs[1].generation, 2);
    check_exchange(&rt, &tun2, &mut gw, [10, 100, 1, 1], b"new tun");

    let states = t.host.get_states();
    assert!(
        states.iter().any(|e| e.error == OCTELIUM_ERR_PLATFORM),
        "{states:?}"
    );
    assert_eq!(states.last().unwrap().error, OCTELIUM_OK, "{states:?}");
}

#[test]
fn test_wireguard_apply_failure() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw1 = rt.block_on(new_gateway([2u8; 32], client_secret));
    let mut gw2 = rt.block_on(new_gateway([3u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw1, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    let applied = spec.apply_revision(t.guard.id());
    t.host.wait_revision(applied, TIMEOUT);
    check_exchange(&rt, &t.tun, &mut gw1, [10, 100, 1, 1], b"hello");

    t.host
        .network_result
        .store(OCTELIUM_ERR_PLATFORM, Ordering::SeqCst);
    spec.mtu = 1300;
    assert!(spec.apply_revision(t.guard.id()) > applied);
    let ev = t.host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert_eq!(ev.revision, applied);
    check_exchange(&rt, &t.tun, &mut gw1, [10, 100, 1, 1], b"after failure");

    t.host.network_result.store(OCTELIUM_OK, Ordering::SeqCst);
    let n = t.host.network_configs.lock().unwrap().len();
    spec.mtu = 1280;
    let applied = spec.apply_revision(t.guard.id());
    let cfgs = t.host.wait_network_configs(n + 1, TIMEOUT);
    assert_eq!(cfgs[n].mtu, 1280);
    let ev = t.host.wait_revision(applied, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");

    t.host
        .network_result
        .store(OCTELIUM_ERR_PLATFORM, Ordering::SeqCst);
    spec.domain = "other.example.com".to_string();
    spec.addresses = vec![("10.200.0.3/32".to_string(), String::new())];
    spec.gateways = vec![get_gateway_spec("gw-2", &gw2, &["10.100.1.0/24"])];
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    let ev = t.host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
    assert_eq!(ev.revision, applied);

    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], b"dropped");
    t.tun.send(&pkt);
    assert!(!rt.block_on(wait_gw_recv(&mut gw2, &pkt, Duration::from_millis(500))));
    assert_eq!(get_stats(t.guard.id()).connected_gateways, 0);

    let tun2 = TunPair::new();
    t.host.set_tun(&tun2);
    t.host.network_result.store(OCTELIUM_OK, Ordering::SeqCst);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    t.host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun2, &mut gw2, [10, 100, 1, 1], b"gw-2");
}

// test_wireguard_no_gateway checks that the tunnel is only connected once there
// is a Gateway that can be used.
#[test]
fn test_wireguard_no_gateway() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(OCTELIUM_TUNNEL_MODE_WIREGUARD, Vec::new());
    spec.key = Some(client_secret);
    let revision = spec.apply_revision(t.guard.id());
    let ev = t.host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_CONNECTING, "{ev:?}");
    assert_eq!(ev.error, OCTELIUM_ERR_TRANSPORT, "{ev:?}");

    spec.gateways
        .push(get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"]));
    let revision = spec.apply_revision(t.guard.id());
    t.host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    let ev = t.host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");

    spec.gateways.clear();
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    let ev = t.host.wait_error(OCTELIUM_ERR_TRANSPORT, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
}

// test_wireguard_no_keepalive checks that a Gateway that is only contacted once
// there is traffic is considered reachable.
#[test]
fn test_wireguard_no_keepalive() {
    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![GatewaySpec {
            id: "gw-1".to_string(),
            hostname: String::new(),
            addresses: vec!["127.0.0.1".to_string()],
            cidrs: vec!["10.100.1.0/24".to_string()],
            wireguard: Some((get_public_key([2u8; 32]), free_port() as i32)),
            use_preshared_key: false,
            quicv0: None,
        }],
    );
    spec.keepalive_seconds = -1;
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    t.host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    assert_eq!(get_stats(t.guard.id()).connected_gateways, 0);

    t.tun.send(&get_ipv4_udp_packet(
        [10, 200, 0, 2],
        [10, 100, 1, 1],
        b"dropped",
    ));
    let ev = t
        .host
        .wait_error(OCTELIUM_ERR_TRANSPORT, Duration::from_secs(25));
    assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
}

// test_wireguard_flow checks that the packets are exchanged with the host
// without any file descriptor.
#[test]
fn test_wireguard_flow() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let host = TestHost::new();
    let tun = TunPair::new();
    let guard = host.new_flow_tunnel(&tun, &host.get_opts());

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    check_exchange(&rt, &tun, &mut gw, [10, 100, 1, 1], b"hello");

    let pkts: Vec<Vec<u8>> = (0..100u8)
        .map(|i| get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], &[i; 1000]))
        .collect();
    for pkt in &pkts {
        tun.send(pkt);
        assert!(rt.block_on(wait_gw_recv(&mut gw, pkt, TIMEOUT)));
    }

    for i in 0..100u8 {
        let pkt = get_ipv4_udp_packet([10, 100, 1, 1], [10, 200, 0, 2], &[i; 1000]);
        gw.in_tx.send(pkt.clone()).unwrap();
        assert!(tun.wait_recv(&pkt, TIMEOUT));
    }

    spec.dns_mode = OCTELIUM_DNS_MODE_FULL;
    let revision = spec.apply_revision(guard.id());
    host.wait_revision(revision, TIMEOUT);
    assert_eq!(host.network_configs.lock().unwrap().len(), 2);
    check_exchange(&rt, &tun, &mut gw, [10, 100, 1, 1], b"new config");

    let st = get_stats(guard.id());
    assert!(st.tx_packets >= 102 && st.rx_packets >= 102, "{st:?}");

    drop(guard);

    let calls = host.flow_calls.load(Ordering::SeqCst);
    gw.in_tx
        .send(get_ipv4_udp_packet(
            [10, 100, 1, 1],
            [10, 200, 0, 2],
            b"freed",
        ))
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.flow_calls.load(Ordering::SeqCst), calls);
}

#[test]
fn test_wireguard_queued_packets() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let port = free_port();
    let mut gw2 = rt.block_on(new_gateway([3u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![
            GatewaySpec {
                wireguard: Some((get_public_key([2u8; 32]), port as i32)),
                ..get_gateway_spec("gw-1", &gw2, &["10.100.1.0/24", "10.100.3.0/24"])
            },
            get_gateway_spec("gw-2", &gw2, &["10.100.2.0/24"]),
        ],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    check_exchange(&rt, &t.tun, &mut gw2, [10, 100, 2, 1], b"hello");

    let moved = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], b"moved");
    let kept = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 3, 1], b"kept");
    let tx_packets = get_stats(t.guard.id()).tx_packets;
    t.tun.send(&moved);
    t.tun.send(&kept);

    let deadline = std::time::Instant::now() + TIMEOUT;
    while get_stats(t.guard.id()).tx_packets < tx_packets + 2 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    let dropped = get_stats(t.guard.id()).tx_dropped_packets;
    spec.gateways[0].cidrs.remove(0);
    spec.gateways[1].cidrs.push("10.100.1.0/24".to_string());
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    while get_stats(t.guard.id()).tx_dropped_packets == dropped {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut gw1 = rt.block_on(new_gateway_with_opts([2u8; 32], client_secret, None, port));
    let got = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), gw1.out_rx.recv())
            .await
            .unwrap()
            .unwrap()
    });
    assert_eq!(got, kept);
    assert!(!rt.block_on(wait_gw_recv(&mut gw1, &moved, Duration::from_millis(300))));
}

#[test]
fn test_wireguard_queue_limit() {
    const GATEWAYS: u8 = 12;
    const MAX_QUEUED_PACKETS: u64 = 1024;

    let socks: Vec<UdpSocket> = (0..GATEWAYS)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        socks
            .iter()
            .enumerate()
            .map(|(i, sock)| GatewaySpec {
                id: format!("gw-{i}"),
                hostname: String::new(),
                addresses: vec!["127.0.0.1".to_string()],
                cidrs: vec![format!("10.100.{i}.0/24")],
                wireguard: Some((
                    get_public_key([i as u8 + 2; 32]),
                    sock.local_addr().unwrap().port() as i32,
                )),
                use_preshared_key: false,
                quicv0: None,
            })
            .collect(),
    );
    spec.key = Some([1; 32]);
    let revision = spec.apply_revision(t.guard.id());
    t.host.wait_revision(revision, TIMEOUT);

    let send = |n: u64| {
        for i in 0..GATEWAYS {
            t.tun.send(&get_ipv4_udp_packet(
                [10, 200, 0, 2],
                [10, 100, i, 1],
                b"hello",
            ));
        }

        let deadline = std::time::Instant::now() + TIMEOUT;
        while get_stats(t.guard.id()).tx_packets < n * u64::from(GATEWAYS) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    };

    send(1);
    assert_eq!(get_stats(t.guard.id()).tx_dropped_packets, 0);

    for i in 2..=100 {
        send(i);
    }
    std::thread::sleep(Duration::from_millis(50));
    let st = get_stats(t.guard.id());
    assert_eq!(st.tx_packets - st.tx_dropped_packets, MAX_QUEUED_PACKETS);
}

#[test]
fn test_wireguard_duplicate_addresses() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let t = new_test_tunnel();
    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);

    let addr = |s: &str| (s.to_string(), String::new());
    spec.addresses = vec![addr("10.200.0.2/32"), addr("10.200.0.2/32")];
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    let cfgs = t.host.wait_network_configs(1, TIMEOUT);
    assert_eq!(cfgs[0].addresses, ["10.200.0.2/32"]);

    spec.addresses[1] = addr("10.200.0.3/32");
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    let cfgs = t.host.wait_network_configs(2, TIMEOUT);
    assert_eq!(cfgs[1].addresses, ["10.200.0.2/32", "10.200.0.3/32"]);
}

#[test]
fn test_free_concurrent() {
    let t = new_test_tunnel();
    let id = t.guard.id();

    t.host.event_delay_ms.store(300, Ordering::SeqCst);
    let spec = get_config_spec(OCTELIUM_TUNNEL_MODE_WIREGUARD, Vec::new());
    assert_eq!(spec.apply(id), OCTELIUM_OK);

    let deadline = std::time::Instant::now() + TIMEOUT;
    while t.host.running_events.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }

    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                octelium::capi::octelium_tunnel_free(id);
                assert_eq!(t.host.running_events.load(Ordering::SeqCst), 0);
                assert_eq!(set_network_state(id, true, ""), OCTELIUM_ERR_NOT_FOUND);
            });
        }
    });
}

#[test]
fn test_wireguard_bind_failure() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_secret = [1u8; 32];
    let mut gw = rt.block_on(new_gateway([2u8; 32], client_secret));

    let t = new_test_tunnel();
    t.host.protect_result.store(-1, Ordering::SeqCst);

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_WIREGUARD,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.key = Some(client_secret);
    assert_eq!(spec.apply(t.guard.id()), OCTELIUM_OK);
    t.host.wait_error(OCTELIUM_ERR_PLATFORM, TIMEOUT);

    let states = t.host.get_states();
    assert!(
        states.iter().all(|e| e.state == OCTELIUM_STATE_CONNECTING),
        "{states:?}"
    );

    t.host.protect_result.store(0, Ordering::SeqCst);
    t.host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &t.tun, &mut gw, [10, 100, 1, 1], b"hello");
}
