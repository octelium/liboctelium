# liboctelium

`liboctelium` is the Octelium tunnel engine embedded by the Octelium client applications. It is
implemented in Rust and it exposes a plain C ABI (`include/octelium.h`). It implements the data
plane of a Connection, i.e. the functionality of the device controller of the Octelium CLI
(`client/octelium/commands/connect/controller`), while the host application implements the
control plane.

## Architecture

```text
Host                        Kotlin (Android), Swift (iOS), Go (desktop)
                            authentication, credentials, persisted state,
                            Cluster API Connect stream, API reconnects,
                            reduction of the ConnectResponse events
        │
        │ C ABI: complete desired Connection state, network state
        ▼
liboctelium                 liboctelium.so / liboctelium.a (Rust)
                            reconciliation, TUN packet I/O, WireGuard (GotaTun),
                            QUICv0 (Quinn), Gateway reconnects, statistics
        │ OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG  (HOST platform mode)
        ▼
OS network interface        VpnService / NEPacketTunnelProvider on mobile,
                            or created by liboctelium itself (NATIVE mode, Linux)
```

The rule that the whole library follows is:

> The host is the Octelium client. liboctelium is its tunnel. Destroying liboctelium loses no
> durable state.

* liboctelium never talks to the Cluster API, never persists anything and never sees a refresh
  token. It has no protobuf, gRPC or database dependency.
* The host passes the complete desired state via `octelium_tunnel_set_config` whenever it
  changes (i.e. upon the initial `ConnectionState` and upon every `AddGateway`,
  `UpdateGateway`, `DeleteGateway` and `UpdateDNS` event). The config mirrors the
  tunnel-relevant subset of `userv1.ConnectionState` field by field along with the local
  preferences, so that the host only copies fields while the Octelium semantics (the L3 mode
  filtering, the MTU, the Cluster DNS search domains, the WireGuard allowed IPs and keepalives)
  are implemented once in liboctelium. liboctelium computes the difference by itself: adding a
  Gateway never reconfigures the network interface and changing the CIDRs of a QUICv0 Gateway
  never reconnects it.
* The configuration of the OS network interface is applied as a whole. In the `HOST` platform
  mode, liboctelium asks the host to apply it via an asynchronous request that returns the TUN
  file descriptor. On iOS, the host can omit the descriptor in which case liboctelium finds the
  utun descriptor of the packet tunnel provider by itself. In the `NATIVE` platform mode
  (currently Linux), liboctelium creates the TUN device and sets its addresses and routes via
  netlink and its DNS via systemd-resolved.
* The QUICv0 transport asks the host for the current short-lived access token whenever it
  (re)connects to a Gateway. A host that has to authenticate again completes the request with
  `OCTELIUM_ERR_UNAUTHENTICATED` which is reported via the tunnel state. The QUICv0 init messages
  are the only protobuf messages of the library and they are encoded manually.
* The host reports the underlying network via `octelium_tunnel_set_network_state`. liboctelium
  suspends its transport while no network is available and rebinds it whenever the network
  changes. The network is never polled.
* The transport sockets can be excluded from the tunnel via the optional `protect_socket`
  callback (i.e. `VpnService.protect` on Android).
* All the callbacks are invoked sequentially from a single liboctelium thread.
  `octelium_tunnel_free` is a strong barrier: no callback is invoked once it returns and all
  the pending requests are abandoned. The WireGuard private key and the access tokens are kept
  in zeroizing memory.
* The internal resource limits (QUIC windows, datagram queues, threads) are selected per
  target. iOS uses the most constrained profile.

## Building

```bash
cargo build --release
```

The build produces `liboctelium.so` (`cdylib`) and `liboctelium.a` (`staticlib`).

* Android: build for `aarch64-linux-android` and `x86_64-linux-android` with the NDK clang
  as the linker. The shared library must be linked with `-Wl,-z,max-page-size=16384`.
* iOS: build the static library for `aarch64-apple-ios` and `aarch64-apple-ios-sim` and
  package it along with `include/octelium.h` as an XCFramework.

## Testing

```bash
cargo test
```

The tests include end-to-end WireGuard and QUICv0 tunnels against local Gateways and a check of
the layout of every C struct of `include/octelium.h` against its Rust counterpart. The native
Linux platform test creates a real TUN device and requires a dedicated network namespace:

```bash
unshare -rn cargo test --test native_linux -- --ignored
```

## License

Apache 2.0. The WireGuard implementation, [GotaTun](https://github.com/mullvad/gotatun), is
licensed under MPL-2.0.
