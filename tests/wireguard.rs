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
    host.tun_fd
        .store(tun.fd(), std::sync::atomic::Ordering::SeqCst);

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

    let st = get_stats(tunnel);
    assert_eq!(st.state, OCTELIUM_STATE_CONNECTED);
    assert_eq!(st.gateways, 1);
    assert_eq!(st.connected_gateways, 1);
    assert!(st.tx_packets >= 1);
    assert!(st.rx_packets >= 1);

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
    host.tun_fd
        .store(tun2.fd(), std::sync::atomic::Ordering::SeqCst);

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
