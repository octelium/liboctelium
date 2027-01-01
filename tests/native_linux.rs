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

use std::process::Command;
use std::time::Duration;

use common::wg::*;
use common::*;
use octelium::abi::*;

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
        device_name: device_name.as_ptr(),
        ..host.get_native_opts()
    };

    let guard = host.new_tunnel_with_opts(&opts);
    let tunnel = guard.id();

    let mut spec = get_native_config_spec(&gw, client_secret);

    assert_eq!(spec.apply(tunnel), OCTELIUM_OK, "{}", get_last_error());
    let ev = host.wait_state(OCTELIUM_STATE_CONNECTED, TIMEOUT);

    assert!(host.network_configs.lock().unwrap().is_empty());

    let info = host.get_network_info().unwrap();
    assert_eq!(info.device_name, DEVICE_NAME);
    assert_eq!(info.mtu, 1300);
    if info.is_dns_configured {
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    } else {
        assert_eq!(ev.error, OCTELIUM_ERR_PLATFORM, "{ev:?}");
        assert!(ev.message.contains("Could not set the DNS"), "{ev:?}");
    }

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

    check_native_exchange(&rt, &mut gw);

    // Updating the routes replaces the stale ones.
    spec.cidr = ("10.101.0.0/16".to_string(), String::new());
    spec.dns_mode = OCTELIUM_DNS_MODE_DISABLED;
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
        assert!(ev.revision < revision);

        run(&["ip", "route", "del", cidr, "dev", "lo"]);
        let ev = host.wait_revision(revision, TIMEOUT);
        assert_eq!(ev.error, OCTELIUM_OK, "{ev:?}");
    }

    drop(guard);

    let out = Command::new("ip")
        .args(["link", "show", "dev", DEVICE_NAME])
        .output()
        .unwrap();
    assert!(!out.status.success());
}
