# liboctelium

`liboctelium` is the Octelium tunnel engine embedded by the Octelium client applications. It is
implemented in Rust and it exposes a plain C ABI (`include/octelium.h`). It implements the data
plane of a Connection, i.e. the functionality of the device controller of the Octelium CLI
(`client/octelium/commands/connect/controller`), while the host application implements the
control plane.

## Architecture

```text
Host                        Kotlin (Android), Swift (iOS), Rust (desktop)
                            authentication, credentials, persisted state,
                            Cluster API Connect stream, API reconnects,
                            reduction of the ConnectResponse events
        │
        │ C ABI: complete desired Connection state, network state
        ▼
liboctelium                 liboctelium.so / liboctelium.a (Rust)
                            reconciliation, TUN packet I/O, WireGuard,
                            QUICv0 (Quinn), Gateway reconnects, statistics
        │ OCTELIUM_REQUEST_APPLY_NETWORK_CONFIG  (HOST platform mode)
        ▼
OS network interface        VpnService (Android), NEPacketTunnelProvider (iOS, macOS),
                            or created by liboctelium itself (NATIVE mode, Linux, macOS,
                            Windows)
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
  file descriptor. On iOS and macOS, there is no such descriptor and the host exchanges the packets
  of its `NEPacketTunnelFlow` in batches via `read_packets`, `octelium_tunnel_send_packets` and
  `write_packets` instead. In the `NATIVE` platform mode, liboctelium creates and configures the
  tunnel interface by itself and it reports its actual name, implementation, MTU and DNS state via
  `OCTELIUM_EVENT_NETWORK`.
* Every config has a revision that is returned by `octelium_tunnel_set_config`. The state events
  report the revision of the last applied config, so that the host knows when a change is in use.
  The tunnel is only connected once at least one of its Gateways has been reached.
* The WireGuard transport is a single task that owns the UDP socket, the TUN device and the state
  of every Gateway. It is built on top of the sans-IO WireGuard state machine of GotaTun. It has
  no periodic timers: it only wakes up for a packet or for the earliest deadline of a Gateway and
  the persistent keepalives of all the Gateways are sent together. The preshared keys are derived
  from `wireguard_preshared_key_root` for the Gateways that use them. On Linux, the `NATIVE` mode
  uses the WireGuard implementation of the kernel instead whenever it is available, in which case
  liboctelium only configures the Gateways via netlink and observes their handshakes and counters.
* The QUICv0 transport asks the host for the current short-lived access token whenever it
  (re)connects to a Gateway. The Gateways that connect at the same time share the same token. A
  host that has to authenticate again completes the request with
  `OCTELIUM_ERR_UNAUTHENTICATED` which is reported via the tunnel state. The QUICv0 init messages
  are the only protobuf messages of the library and they are encoded manually. The certificates of
  the Gateways are verified by the OS, by the public CA certificates that are built into the library
  on Android, or by the `root_certs` of the host.
* The host reports the underlying network via `octelium_tunnel_set_network_state`. liboctelium
  suspends its transport while no network is available and rebinds it whenever the network
  changes: the WireGuard sessions are kept and the QUICv0 connections are migrated. Reporting the
  same network again (e.g. once the device wakes up) verifies that the Gateways are still
  reachable. The network is never polled.
* Every address of a Gateway is used. The addresses that have a route are tried first, the IPv4
  addresses are synthesized for NAT64 networks on iOS and the next address is tried whenever the
  current one does not respond.
* Once the tunnel interface has been established, a failure to apply the network configuration or to use
  the device is retried by liboctelium itself. A failure to establish it for the first time is
  reported as `OCTELIUM_STATE_FAILED` and it is up to the host to retry.
* The transport sockets can be excluded from the tunnel via the optional `protect_socket`
  callback (i.e. `VpnService.protect` on Android).
* The events and the requests are delivered sequentially from a single liboctelium thread while the
  other callbacks are invoked from the threads that need them. All of them must return promptly.
  `octelium_tunnel_free` is a strong barrier: no callback is invoked once it returns and all
  the pending requests are abandoned. The WireGuard private key and the access tokens are kept
  in zeroizing memory.
* The internal resource limits (threads, packet pools, socket and datagram buffers) are selected
  per target. iOS uses the most constrained profile.

## Platforms

| OS      | `HOST`                   | `NATIVE`                                                       |
| ------- | ------------------------ | -------------------------------------------------------------- |
| Android | `VpnService`             |                                                                |
| iOS     | `NEPacketTunnelProvider` |                                                                |
| macOS   | `NEPacketTunnelProvider` | utun, `ifconfig`, `route`, `SCDynamicStore`. It requires root  |
| Linux   |                          | WireGuard or TUN, netlink, systemd-resolved. It requires root  |
| Windows |                          | Wintun, IP Helper, NRPT. It requires an administrator          |

On macOS, the `HOST` mode is meant for the applications that embed a packet tunnel provider, which
is the only way to be published on the App Store, and it requires the Network Extension entitlement.
The `NATIVE` mode requires neither an entitlement nor a signature but the process must run as root.
The DNS keys that it sets belong to the session of the process, so that macOS removes them even if
the process crashes.

On Linux, WireGuard is implemented by the kernel by default. liboctelium falls back to a TUN device if
the kernel does not support it (e.g. the `wireguard` module is not available) while QUICv0 always uses
a TUN device. The host can enforce either of them via `implementation_mode`, which can be changed at
any time. The DNS is set via systemd-resolved, in which case only the queries of the Cluster domains
are sent to the Cluster DNS servers. Otherwise, `/etc/resolv.conf` is replaced until the tunnel is
closed and the Cluster DNS servers are used for all the domains, which is reported as an error of the
connected tunnel unless the DNS mode is `FULL`. The lines that are added to `/etc/resolv.conf` by
another process in the meantime are restored along with its original content. Only one tunnel can use
`/etc/resolv.conf` at a time, including those of the Octelium CLI. A WireGuard interface of the kernel
and `/etc/resolv.conf` outlive a process that crashes, hence the host is supposed to call
`octelium_cleanup` once it starts. It only removes the interfaces that were created by a liboctelium
process that no longer runs. The interface is configured again if its addresses, its routes, its
Gateways or its DNS are modified by another process and it is created again if it is removed. A route
that already belongs to another interface is rejected. If IPv6 is disabled, only the IPv4 addresses are
used.

On Windows, only Windows 10 version 2004 (build 19041) and later are supported. The `NATIVE` mode loads `wintun.dll` from the
directory of the liboctelium library or from that of the application. The adapter, its addresses and
its routes are removed by Windows along with the process. The queries of the Cluster domains are
sent to the Cluster DNS servers via a rule of the Name Resolution Policy Table (NRPT) while those of
the other domains are not affected. Unlike the adapter, the rule outlives a process that crashes, but
not a reboot, hence the host is supposed to call `octelium_cleanup` once it starts. Calling it after
`octelium_tunnel_free` confirms that the rule is removed. If the rules are managed by the Group Policy
of the machine or if another tunnel already uses the same domains, the Cluster DNS servers are set for
the adapter itself and Windows can use them for all the domains, which is reported as an error of the
connected tunnel. The adapter never registers its addresses in the DNS even if the DNS mode is
disabled. The adapter is configured again if its addresses or routes are removed by another process or
by Windows itself (e.g. after a sleep). A route that already belongs to another tunnel is rejected. In
the `HOST` mode, the packets can only be exchanged via `read_packets` and `write_packets`.

In the `NATIVE` mode, a DNS that cannot be configured does not prevent the tunnel from being connected.
It is reported as an error of the connected tunnel and it is tried again. The tunnel is `RECONNECTING`
if its addresses or its routes cannot be completely configured (e.g. a route that belongs to another
interface) after it has been established. The rest of the config is still applied and it is tried again.

## Building

```bash
cargo build --release
```

The build produces `liboctelium.so` or `liboctelium.dylib` (`cdylib`) and `liboctelium.a`
(`staticlib`).

* Android: build for `aarch64-linux-android` and `x86_64-linux-android` with the NDK clang
  as the linker. The shared library must be linked with `-Wl,-z,max-page-size=16384`.
* iOS: build the static library for `aarch64-apple-ios` and `aarch64-apple-ios-sim` and
  package it along with `include/octelium.h` as an XCFramework. The application must be linked with
  the `Security` and `CoreFoundation` frameworks.
* macOS: build for `aarch64-apple-darwin` and `x86_64-apple-darwin` and merge the libraries via
  `lipo`. The install name of the shared library is `@rpath/liboctelium.dylib`.
* Windows: build for `x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc`. The build produces
  `octelium.dll`, which does not require the Visual C++ Redistributable, along with its import
  library `octelium.dll.lib`. The host must ship the `wintun.dll` of the same architecture that is
  published on [wintun.net](https://www.wintun.net).

## Testing

```bash
cargo test
```

The tests include end-to-end WireGuard and QUICv0 tunnels against local Gateways and a check of
the constants, the functions and the layout of every C struct of `include/octelium.h` against their
Rust counterparts. The native
platform tests create real tunnel interfaces. On Linux, they run within dedicated network and mount
namespaces, so that they do not affect the machine, and they require the `wireguard` kernel module,
`ip` and `wg`. On macOS, they run as root and they temporarily set the routes and the DNS of the
machine. On Windows, they do so too, they must be run by an administrator and `wintun.dll` must be in
the directory of the test executable, which is printed by
`cargo test --test native_windows --no-run`:

```bash
make test-native
```

`make` is not needed on Windows:

```powershell
cargo test --test native_windows -- --ignored --test-threads=1
```

## Releasing

The tag must match the package version in `Cargo.toml` and `Cargo.lock`. Pushing the tag triggers
`release.yaml`, which runs the Linux, macOS and Windows checks, signs `octelium.dll` and publishes a
GitHub release once they pass.

The release includes `liboctelium-windows-amd64.zip` and `liboctelium-windows-arm64.zip`, each of
which contains a signed `octelium.dll`, along with their checksums and their provenance. The Windows
releases of Octelium Desktop bundle that library as is. The other clients build the library from the
source of the latest release with the locked dependencies and the C header from the same revision.

The library is signed via Azure Artifact Signing in the `windows-signing` environment of the
repository, which is only available to the `main` branch and the release tags. Run the
`Test Windows signing` workflow in order to sign and verify the library without releasing it.

## License

Apache 2.0. The WireGuard state machine, [GotaTun](https://github.com/mullvad/gotatun), is
licensed under MPL-2.0.
