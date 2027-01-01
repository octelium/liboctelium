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

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::mpsc;

use common::*;
use octelium::abi::*;

const TIMEOUT: Duration = Duration::from_secs(10);

const ACCESS_TOKEN: &str = "valid-access-token";

// Gateway emulates the QUICv0 server of the Octelium Gateway agent.
struct Gateway {
    endpoint: quinn::Endpoint,
    addr: SocketAddr,
    pkt_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    conn: Arc<Mutex<Option<quinn::Connection>>>,
    connections: Arc<AtomicU64>,
    tokens: Arc<Mutex<Vec<String>>>,
    cert: String,
}

const HOSTNAME: &str = "gw.example.com";

fn get_server_config(cert: &rcgen::CertifiedKey<rcgen::KeyPair>) -> quinn::ServerConfig {
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];

    quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()))
}

fn decode_init_request(payload: &[u8]) -> Option<String> {
    if payload.first() != Some(&0x0a) {
        return None;
    }

    let mut len = 0usize;
    let mut i = 1;
    loop {
        let b = *payload.get(i)?;
        len |= ((b & 0x7f) as usize) << (7 * (i - 1));
        i += 1;
        if b < 0x80 {
            break;
        }
    }

    String::from_utf8(payload.get(i..i + len)?.to_vec()).ok()
}

async fn handle_conn(
    incoming: quinn::Incoming,
    pkt_tx: mpsc::UnboundedSender<Vec<u8>>,
    cur: Arc<Mutex<Option<quinn::Connection>>>,
    tokens: Arc<Mutex<Vec<String>>>,
) -> Option<()> {
    let conn = incoming.await.ok()?;
    let (mut send, mut recv) = conn.accept_bi().await.ok()?;

    let mut hdr = [0u8; 8];
    recv.read_exact(&mut hdr).await.ok()?;
    let size = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let typ = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    assert_eq!(typ, 1);
    assert!(size > 0 && size <= 4096);

    let mut payload = vec![0u8; size];
    recv.read_exact(&mut payload).await.ok()?;

    let token = decode_init_request(&payload)?;
    tokens.lock().unwrap().push(token.clone());

    if token != ACCESS_TOKEN {
        conn.close(8u32.into(), b"");
        return None;
    }

    send.write_all(&[0, 0, 0, 2, 0, 0, 0, 1, 0x08, 0x01])
        .await
        .ok()?;

    *cur.lock().unwrap() = Some(conn.clone());

    loop {
        let pkt = conn.read_datagram().await.ok()?;
        let _ = pkt_tx.send(pkt.to_vec());
    }
}

fn new_gateway(rt: &tokio::runtime::Runtime) -> Gateway {
    let _guard = rt.enter();

    let cert = rcgen::generate_simple_self_signed(vec![HOSTNAME.to_string()]).unwrap();
    let endpoint =
        quinn::Endpoint::server(get_server_config(&cert), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let (pkt_tx, pkt_rx) = mpsc::unbounded_channel();
    let conn = Arc::new(Mutex::new(None));
    let connections = Arc::new(AtomicU64::new(0));
    let tokens = Arc::new(Mutex::new(Vec::new()));

    rt.spawn({
        let endpoint = endpoint.clone();
        let conn = conn.clone();
        let connections = connections.clone();
        let tokens = tokens.clone();
        async move {
            while let Some(incoming) = endpoint.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(handle_conn(
                    incoming,
                    pkt_tx.clone(),
                    conn.clone(),
                    tokens.clone(),
                ));
            }
        }
    });

    Gateway {
        endpoint,
        addr,
        pkt_rx,
        conn,
        connections,
        tokens,
        cert: cert.cert.pem(),
    }
}

fn get_gateway_spec(id: &str, gw: &Gateway, cidrs: &[&str]) -> GatewaySpec {
    GatewaySpec {
        id: id.to_string(),
        hostname: String::new(),
        addresses: vec![gw.addr.ip().to_string()],
        cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        wireguard: None,
        use_preshared_key: false,
        quicv0: Some(gw.addr.port() as i32),
    }
}

fn check_exchange(
    rt: &tokio::runtime::Runtime,
    tun: &TunPair,
    gw: &mut Gateway,
    dst: [u8; 4],
    payload: &[u8],
) {
    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], dst, payload);

    let ok = (0..20).any(|_| {
        tun.send(&pkt);
        rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(500), async {
                while let Some(got) = gw.pkt_rx.recv().await {
                    if got == pkt {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false)
        })
    });
    assert!(ok, "Timed out waiting for the packet at the gw");

    let pkt = get_ipv4_udp_packet(dst, [10, 200, 0, 2], payload);
    let ok = (0..20).any(|_| {
        let Some(conn) = gw.conn.lock().unwrap().clone() else {
            std::thread::sleep(Duration::from_millis(500));
            return false;
        };
        let _ = conn.send_datagram(pkt.clone().into());
        tun.wait_recv(&pkt, Duration::from_millis(500))
    });
    assert!(ok, "Timed out waiting for the packet from the gw");
}

#[test]
fn test_quicv0() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    let mut gw1 = new_gateway(&rt);
    let mut gw2 = new_gateway(&rt);

    let host = TestHost::new();
    *host.access_token.lock().unwrap() = ACCESS_TOKEN.to_string();

    let tun = TunPair::new();
    host.set_tun(&tun);

    let guard = host.new_insecure_tunnel();
    let tunnel = guard.id();

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_QUICV0,
        vec![get_gateway_spec("gw-1", &gw1, &["10.100.1.0/24"])],
    );
    spec.key = None;
    spec.l3_mode = OCTELIUM_L3_MODE_V4;

    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    let cfgs = host.wait_network_configs(1, TIMEOUT);
    assert_eq!(cfgs[0].addresses, vec!["10.200.0.2/32"]);
    assert_eq!(cfgs[0].routes, vec!["10.100.0.0/16"]);

    assert_eq!(gw1.tokens.lock().unwrap().as_slice(), &[ACCESS_TOKEN]);

    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"hello");
    assert!(!host.protected.lock().unwrap().is_empty());

    let st = get_stats(tunnel);
    assert_eq!(st.state, OCTELIUM_STATE_CONNECTED);
    assert_eq!(st.gateways, 1);
    assert_eq!(st.connected_gateways, 1);

    // Adding a Gateway keeps the connection of the existing one.
    spec.gateways
        .push(get_gateway_spec("gw-2", &gw2, &["10.100.2.0/24"]));
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    check_exchange(&rt, &tun, &mut gw2, [10, 100, 2, 1], b"gw-2");
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"gw-1");
    assert_eq!(gw1.connections.load(Ordering::SeqCst), 1);

    // Updating the CIDRs of a Gateway only updates the routes.
    spec.gateways[0].cidrs.push("10.100.3.0/24".to_string());
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 3, 1], b"new cidr");
    assert_eq!(gw1.connections.load(Ordering::SeqCst), 1);

    // Changing the network migrates the connections of the Gateways.
    let protected = host.protected.lock().unwrap().len();
    assert_eq!(set_network_state(tunnel, true, "network-2"), OCTELIUM_OK);
    check_exchange(
        &rt,
        &tun,
        &mut gw1,
        [10, 100, 1, 1],
        b"after network change",
    );
    let deadline = std::time::Instant::now() + TIMEOUT;
    while host.protected.lock().unwrap().len() <= protected {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    // The packets of the largest MTU fit within the datagrams.
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], &[7; 1252]);

    // The connections survive a short network loss.
    assert_eq!(set_network_state(tunnel, false, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);
    assert_eq!(set_network_state(tunnel, true, "network-3"), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"after network loss");

    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(gw1.connections.load(Ordering::SeqCst), 1);
    assert_eq!(gw2.connections.load(Ordering::SeqCst), 1);

    // The Gateway connection is lost and the access token is no longer valid.
    host.token_result
        .store(OCTELIUM_ERR_UNAUTHENTICATED, Ordering::SeqCst);
    spec.gateways.remove(1);
    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());

    gw1.conn
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .close(0u32.into(), b"");

    let ev = host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);
    let ev = if ev.error == OCTELIUM_ERR_UNAUTHENTICATED {
        ev
    } else {
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            let ev = host.get_states().last().cloned().unwrap();
            if ev.error == OCTELIUM_ERR_UNAUTHENTICATED || std::time::Instant::now() > deadline {
                break ev;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    assert_eq!(ev.error, OCTELIUM_ERR_UNAUTHENTICATED, "{ev:?}");

    // The host retries immediately once the user is authenticated again.
    host.token_result.store(OCTELIUM_OK, Ordering::SeqCst);
    assert_eq!(set_network_state(tunnel, true, "network-3"), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw1, [10, 100, 1, 1], b"reconnected");

    // The Gateway rejects an invalid access token.
    *host.access_token.lock().unwrap() = "invalid".to_string();
    gw1.conn
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .close(0u32.into(), b"");
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);
    assert_eq!(set_network_state(tunnel, true, "network-3"), OCTELIUM_OK);

    let deadline = std::time::Instant::now() + TIMEOUT;
    while !gw1.tokens.lock().unwrap().iter().any(|t| t == "invalid") {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }

    // Switching the tunnel mode replaces the transport.
    spec.tunnel_mode = OCTELIUM_TUNNEL_MODE_WIREGUARD;
    assert_eq!(spec.apply(tunnel), OCTELIUM_ERR_INVALID_ARGUMENT);
    assert!(
        get_last_error().contains("private key"),
        "{}",
        get_last_error()
    );

    drop(guard);

    gw1.endpoint.close(0u32.into(), b"");
    gw2.endpoint.close(0u32.into(), b"");
}

// test_quicv0_flow checks that the packets are exchanged with the host without
// any file descriptor.
#[test]
fn test_quicv0_flow() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut gw = new_gateway(&rt);

    let host = TestHost::new();
    *host.access_token.lock().unwrap() = ACCESS_TOKEN.to_string();
    let tun = TunPair::new();
    let guard = host.new_flow_tunnel(
        &tun,
        &octelium_tunnel_opts_t {
            insecure_tls: 1,
            ..host.get_opts()
        },
    );

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_QUICV0,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    let revision = spec.apply_revision(guard.id());
    let ev = host.wait_revision(revision, TIMEOUT);
    assert_ne!(ev.state, OCTELIUM_STATE_IDLE, "{ev:?}");
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw, [10, 100, 1, 1], b"hello");

    let conn = gw.conn.lock().unwrap().clone().unwrap();
    let pkts: Vec<Vec<u8>> = (0..100u8)
        .map(|i| get_ipv4_udp_packet([10, 100, 1, 1], [10, 200, 0, 2], &[i; 1000]))
        .collect();
    for pkt in &pkts {
        conn.send_datagram(pkt.clone().into()).unwrap();
    }
    for pkt in &pkts {
        assert!(tun.wait_recv(pkt, TIMEOUT));
    }

    // The packets are not read while there is no network.
    assert_eq!(set_network_state(guard.id(), false, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);

    let pkt = get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], b"no network");
    tun.send(&pkt);
    let is_received = rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(500), async {
            while let Some(got) = gw.pkt_rx.recv().await {
                if got == pkt {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    });
    assert!(!is_received);

    assert_eq!(set_network_state(guard.id(), true, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw, [10, 100, 1, 1], b"network");

    assert_eq!(set_network_state(guard.id(), false, ""), OCTELIUM_OK);
    host.wait_state(OCTELIUM_STATE_RECONNECTING, TIMEOUT);

    spec.gateways.clear();
    let revision = spec.apply_revision(guard.id());
    let ev = host.wait_revision(revision, TIMEOUT);
    assert_eq!(ev.state, OCTELIUM_STATE_RECONNECTING, "{ev:?}");
    assert_eq!(ev.error, OCTELIUM_ERR_TRANSPORT, "{ev:?}");
}

// test_quicv0_fragmentation checks that the largest packets are sent over a
// network whose MTU is lower than that of the datagrams.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires CAP_NET_ADMIN within a dedicated network namespace"]
fn test_quicv0_fragmentation() {
    let out = std::process::Command::new("ip")
        .args(["link", "set", "lo", "mtu", "1280", "up"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut gw = new_gateway(&rt);

    let host = TestHost::new();
    *host.access_token.lock().unwrap() = ACCESS_TOKEN.to_string();
    let tun = TunPair::new();
    host.set_tun(&tun);
    let guard = host.new_insecure_tunnel();

    let spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_QUICV0,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    for round in 0..8u8 {
        let pkts: Vec<Vec<u8>> = (0..16u8)
            .map(|i| get_ipv4_udp_packet([10, 200, 0, 2], [10, 100, 1, 1], &[round * 16 + i; 1252]))
            .collect();
        for pkt in &pkts {
            tun.send(pkt);
        }

        let received = rt.block_on(async {
            tokio::time::timeout(TIMEOUT, async {
                let mut ret = Vec::new();
                while ret.len() < pkts.len() {
                    ret.push(gw.pkt_rx.recv().await.unwrap());
                }
                ret
            })
            .await
        });
        assert_eq!(received.unwrap(), pkts, "{round}");
    }
}

// test_quicv0_mtu checks that a Gateway that cannot receive the packets of the
// largest size is reported.
#[test]
fn test_quicv0_mtu() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gw = new_gateway(&rt);

    let mut endpoint_cfg = quinn::EndpointConfig::default();
    endpoint_cfg.max_udp_payload_size(1200).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec![HOSTNAME.to_string()]).unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let endpoint = {
        let _guard = rt.enter();
        quinn::Endpoint::new(
            endpoint_cfg,
            Some(get_server_config(&cert)),
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    };
    rt.spawn(async move {
        let mut conns = Vec::new();
        while let Some(incoming) = endpoint.accept().await {
            conns.push(incoming.await);
        }
    });

    let host = TestHost::new();
    let tun = TunPair::new();
    host.set_tun(&tun);
    let guard = host.new_insecure_tunnel();

    let spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_QUICV0,
        vec![GatewaySpec {
            quicv0: Some(addr.port() as i32),
            ..get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])
        }],
    );
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_error(OCTELIUM_ERR_TRANSPORT, TIMEOUT);
    assert!(ev.message.contains("MTU: 1280"), "{ev:?}");
    assert_eq!(ev.state, OCTELIUM_STATE_CONNECTING, "{ev:?}");
}

// test_quicv0_access_token checks that the Gateways that connect at the same
// time share the same access token.
#[test]
fn test_quicv0_access_token() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let gws: Vec<Gateway> = (0..4).map(|_| new_gateway(&rt)).collect();

    let host = TestHost::new();
    *host.access_token.lock().unwrap() = ACCESS_TOKEN.to_string();
    let tun = TunPair::new();
    host.set_tun(&tun);
    let guard = host.new_insecure_tunnel();

    let specs = gws
        .iter()
        .enumerate()
        .map(|(i, gw)| get_gateway_spec(&format!("gw-{i}"), gw, &[&format!("10.100.{i}.0/24")]))
        .collect();
    let spec = get_config_spec(OCTELIUM_TUNNEL_MODE_QUICV0, specs);
    assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());

    let deadline = std::time::Instant::now() + TIMEOUT;
    while get_stats(guard.id()).connected_gateways != 4 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(host.token_requests.load(Ordering::SeqCst), 1);
}

// test_quicv0_tls checks that the certificate of the Gateway is verified and
// that the addresses are used if its hostname cannot be resolved.
#[test]
fn test_quicv0_tls() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut gw = new_gateway(&rt);

    let mut spec = get_config_spec(
        OCTELIUM_TUNNEL_MODE_QUICV0,
        vec![get_gateway_spec("gw-1", &gw, &["10.100.1.0/24"])],
    );
    spec.gateways[0].hostname = HOSTNAME.to_string();

    let run = |root_certs: &str| {
        let host = TestHost::new();
        *host.access_token.lock().unwrap() = ACCESS_TOKEN.to_string();
        let tun = TunPair::new();
        host.set_tun(&tun);

        let root_certs = std::ffi::CString::new(root_certs).unwrap();
        let guard = host.new_tunnel_with_opts(&octelium_tunnel_opts_t {
            root_certs: root_certs.as_ptr(),
            ..host.get_opts()
        });
        assert_eq!(spec.apply(guard.id()), OCTELIUM_OK, "{}", get_last_error());
        (host, tun, guard)
    };

    let (host, _tun, guard) = run("");
    let deadline = std::time::Instant::now() + TIMEOUT;
    while !host
        .get_states()
        .iter()
        .any(|e| e.error == OCTELIUM_ERR_TRANSPORT && e.message.contains("certificate"))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "{:?}",
            host.get_states()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(gw.tokens.lock().unwrap().is_empty());
    drop(guard);

    let (host, tun, _guard) = run(&gw.cert);
    host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);
    check_exchange(&rt, &tun, &mut gw, [10, 100, 1, 1], b"hello");
}
