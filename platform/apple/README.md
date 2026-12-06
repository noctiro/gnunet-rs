# GNUnet on Apple platforms

`GNUnetNode` embeds the [node SDK](../sdk/README.md) in an Apple app.
`GNUnetGNSClient` queries a deployed GNUnet GNS REST service over HTTPS.

| Profile | Minimum OS | Package flag | Native extension entry points |
| --- | --- | --- | --- |
| iPhone (iOS) | 15 | Default | Packet Tunnel; DNS Proxy from 18 |
| iPad (iPadOS, including Shared iPad) | 15 | Default | Packet Tunnel; DNS Proxy from 18 |
| macOS (arm64 and x86-64) | 12 | `--macos` | Packet Tunnel app and system extensions; separate DNS Proxy system extension from 15 |
| visionOS | 2 | `--visionos` | Packet Tunnel and DNS Proxy |
| tvOS | 17 | `--tvos` | Device-wide Packet Tunnel |
| Mac Catalyst (arm64 and x86-64) | 15 (macOS 12) | `--mac-catalyst` | Packet Tunnel |
| iPhone and iPad apps on Apple silicon Macs | macOS 12 | iOS device slice | Packet Tunnel |
| iPhone and iPad apps on Apple Vision Pro | visionOS compatibility mode | iOS device slice | Qualify provider deployment separately |
| watchOS | 9 on arm64_32 devices and simulator; 26 on arm64 devices | Standalone Swift GNS client | None |

The [launchd recipe](macos/node/README.md) ships with the desktop node. For
Developer ID distribution of Packet Tunnel, use the
[system extension](../../tools/ci/sdk-consumers/apple/README.md#developer-id-system-extension).
Native macOS, Mac Catalyst and iOS Packet Tunnel app extensions on Mac use
[App Store distribution](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).

## Build and import

Use Xcode with the iOS 18 SDK or newer and the workspace Rust toolchain.
Install both default Rust targets and run the package builder from the
repository root.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
platform/apple/build-sdk.sh
```

Add the printed Swift package path under `target/apple/` in Xcode with
**Add Local**, then link `GNUnetNode`. For Intel simulators, add
`x86_64-apple-ios` and pass `--intel-simulator`. Set `GNUNET_APPLE_BUILD_JOBS`
to override the default of one Cargo job.

The profile flags can be combined. With the visionOS and tvOS SDKs installed,
build every native profile:

```sh
platform/apple/build-sdk.sh --all-platforms --rust-targets \
  | xargs rustup target add
platform/apple/build-sdk.sh --all-platforms
```

Pass `--archive` to produce `GNUnetNode.zip`. Extract and add the enclosed
directory as a local Swift package. For archive and signed deployment checks,
see the [Xcode consumer guide](../../tools/ci/sdk-consumers/apple/README.md).

## Configure and own the peer

Supply existing private `0700` directories. Keep the state directory across
launches to preserve identity. The IPC directory must fit Darwin's Unix socket
address including `/transport` and the terminator. Use the container's temporary
directory if it fits, or a shorter private directory on a simulator.

On tvOS, store local node state in the app's Caches directory. The system can
evict it; the peer identity survives only while its key remains available.

```swift
import GNUnetNode

let node = GNUnetNode(options: GNUnetNodeOptions(
    stateDirectory: stateURL.path,
    ipcDirectory: ipcURL.path
))

try await node.start()
let status = try await node.snapshot() // Poll for readiness or failure.
await node.stop()
```

The default `peers` listens on IPv4 loopback with ephemeral ports. Use
`.listening(tcp:udp4:udp6:)` to select numeric TCP or UDP binds independently.
For IPv6-only UDP, use `.listening(udp6: "[::1]:0")`. Use `.listening()` with
a configuration file that selects a [configured listener](../sdk/README.md#inputs-and-capabilities).
Use `peers: .outboundTCP` for [dial-only mode](../sdk/README.md#inputs-and-capabilities).
`ready.listeners` carries the initial IP listener inventory. An `NWPathMonitor`
requests address rescans. Set startup upstreams with `dnsServers`, or use
`try await node.setDnsServers(servers)` for the current run. The list accepts up
to 32 numeric endpoints and 4096 UTF-8 bytes. An empty list clears upstreams;
restart restores the startup options. `NWPath.supportsDNS` only supplies
availability, so the app supplies the desired resolver addresses.

Set the app's local-network usage description when connecting to peers on the
local network. [Apple local network privacy](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)

`start()` returns once launched; `snapshot()` exposes readiness or failure.
`stop()` waits for the join. Cancellation of the waiting Swift task does not
cancel a submitted lifecycle operation. Restart a stopped owner with `start()`.

## Optional trusted bootstrap HELLOs

Install [packaged HELLOs](../sdk/README.md#bootstrap-hellos) from the Swift
resource bundle on the app's file-I/O queue before starting the node:

```swift
let bootstrap = try GNUnetBootstrap.install(in: privateAssetsURL)
let node = GNUnetNode(options: GNUnetNodeOptions(
    stateDirectory: stateURL.path,
    ipcDirectory: ipcURL.path,
    configurationFile: selectedConfigurationURL?.path,
    bootstrapDataDirectory: bootstrap.path
))
```

## App lifecycle

In an iOS, iPadOS, visionOS, tvOS or Mac Catalyst app, retain one
`GNUnetApplicationLifecycle` at app scope and pass it your node and
`UIApplication.shared`. The bridge follows UIKit's application notifications,
so closing or backgrounding one window leaves the node running while another
window is in the foreground. Use the bridge as the node's start and stop
owner. Its `onStartError` callback runs on the main actor if the current node
fails before readiness. When the app backgrounds, the bridge cancels startup
observation and asks UIKit for time to retire the node; UIKit controls suspension.
[Apple background execution](https://developer.apple.com/documentation/uikit/extending-your-app-s-background-execution-time)

In a native macOS app, call `start()` and await `stop()` from the app's lifecycle;
the UIKit bridge is not part of that target. A sandboxed app needs the
outgoing network entitlement and, for peer listeners, the incoming network
entitlement. Keep node state and the IPC directory in locations accessible to
the app's sandbox.
[App Sandbox network entitlements](https://developer.apple.com/documentation/security/app-sandbox)

## Packet tunnel resource ownership

Most hosts use `GNUnetPacketTunnelNode` below. Direct callers of
`GNUnetPacketTunnelResources(provider:)` supply one `GNUnetPacketTunnelPlan`
per OS session (up to 64 addresses, 128 routes and 32 DNS servers).
Use the native settings result: `.appliedWhileClosing` still requires removal.

Rearm `read(completion:)` only when the caller can accept a batch. The owner
keeps up to 64 packets and 4 MiB and drops the excess tail. Each write handles
one raw IP packet and reports `.accepted` or `.unknown`; do not replay an
uncertain write. Keep the owner until `close(completion:)` reports retirement.
The `.cleared` result requires successful `setTunnelNetworkSettings(nil)`.

## Packet tunnel node

`GNUnetPacketTunnelNode(provider:options:hostPolicy:)` binds the shared SDK's
application-packet VPN controller to these original native resources. Supply
`peers: .outboundTCP` in its node options to dial peers using the official GNUnet
TCP protocol. Apple's packet-tunnel guidance
excludes hosting a network listener or proxy server in this provider.
[Apple packet-tunnel usage](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)

The required `GNUnetPacketTunnelHostPolicy.prepareUpstream` callback receives
the current `NWPath`. Establish or verify safe upstream routing before returning
the permitted numeric DNS endpoints for that path. The application maintains
that routing policy throughout the tunnel lifetime. Leave
`GNUnetNodeOptions.dnsServers` empty for a packet tunnel node.

The SDK clears old Resolver upstreams when a new path is observed. It cancels
superseded preparation, waits for it to settle and processes only the latest
path. Results for an unsatisfied path leave the Resolver's upstream list empty.
Node startup waits for the first qualified snapshot. The callback must honor
cancellation and return when its original work has settled.
[Apple path monitoring](https://developer.apple.com/documentation/network/nwpathmonitor)

The host policy's `dnsServers` configures NetworkExtension's tunnel DNS settings.
Exclusion routes must stay outside the GNUnet virtual prefixes. Deployment
supplies the appropriate entitlement, provider configuration and upstream route
policy for its endpoints.

Complete `startTunnel` after `start()` returns; it waits for native settings
and the node. The route MTU must fit the packet capacity (1500 bytes by default).

`stop()` requests shared node shutdown and waits up to the configured drain
budget. `retirementPending` leaves original cleanup in progress. Use
`stopAndWaitForRetirement()` for the provider's original `stopTunnel` callback.
It awaits the terminal result from the same owner, including native settings
removal, command-reader retirement and termination of the original node worker.
A terminal failure reports the actual settings error. Cancelling `start()`
requests the same original stop. Any in-flight host preparation must settle
before successful retirement. See the
[signed deployment checks](../../tools/ci/sdk-consumers/apple/README.md#packet-tunnel-deployment).

## Remote GNS

Link `GNUnetGNSClient` to resolve GNS names without running an embedded peer.
The product is available on macOS, Mac Catalyst, iOS, iPadOS, tvOS, visionOS
and watchOS. Use the node archive if the app also links `GNUnetNode`. Otherwise,
use the standalone `GNUnetGNSClient.zip` archive:

```sh
platform/apple/build-sdk.sh --gns-client --archive
```

Extract it and add `GNUnetGNSClient/` as a local Swift package in Xcode, or add
[`platform/apple/gns-client`](gns-client/Package.swift) directly from a checkout.
The standalone package needs Swift 6 to build and contains no native archive.

The client uses the same `GET /gns/<name>` operation as the official REST
plugin. Give it the HTTPS origin of a deployment you trust to resolve names.
Serve only the read-only GNS route through the reverse proxy, leaving other
GNUnet REST routes on the private upstream.

```swift
import Foundation
import GNUnetGNSClient

let client = try GNUnetGNSClient(origin: resolverOrigin)
let answer = try await client.lookup("name.example", recordType: "A")
for record in answer.records {
    print(record.value)
}
```

Omit `recordType` to request every record type. The client returns the server's
resolved name, values, expiration and flags. An empty result and an unknown
name (HTTP 404) remain distinct. Requests time out after 30 seconds, reject
redirects and read at most 256 KiB of JSON. The client uses normal TLS trust;
the remote GNUnet service performs the GNS resolution. On Apple Watch, only
this client runs on device. The operating system blocks the BSD sockets and
general background peer traffic required by the embedded node.
[Apple watchOS networking](https://developer.apple.com/documentation/technotes/tn3135-low-level-networking-on-watchos)

## DNS Proxy provider

On iOS and iPadOS 18 or later and visionOS 2 or later, subclass
`GNUnetDNSProxyProvider` in an app extension and select it as the principal class for
`com.apple.networkextension.dns-proxy`. Sign the extension with the `dns-proxy`
Network Extension entitlement. Use a managed device-wide configuration or a
managed per-app DNS proxy where supported by the enrollment and OS. On Shared
iPad, deploy the same iPadOS extension with a device-channel payload or, on
iPadOS 27 or later, a system-scope declaration. Both keep the configuration at
device scope across user sessions.

Deploy the [native system extension](../../apps/gnunet-service-dns/macos/README.md)
on macOS 15 or later and the native visionOS extension on Apple Vision Pro.
[Provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment#Deploying-a-DNS-proxy-provider) ·
[Device management payload](https://developer.apple.com/documentation/devicemanagement/dnsproxy) ·
[Declarative DNS Proxy configuration](https://developer.apple.com/documentation/devicemanagement/networkdnsproxy)

Set `GNUNET_CONFIG` in `ProviderConfiguration` to a filename in the signed
extension bundle, such as `dns.conf`, or an absolute path to a file the
extension can read. For system starts without this option, set a default on
the extension's principal class:

```swift
final class DnsProxyProvider: GNUnetDNSProxyProvider, @unchecked Sendable {
    override class var defaultConfigurationResource: String? { "dns.conf" }
}
```

Add `dns.conf` to the extension target's bundle resources. A supplied option
takes precedence; an invalid option fails startup.
The worker loads bundle defaults from `share/gnunet/config.d` before the
selected file. Choose a private listener namespace accessible to clients of
the DNS service. For an extension with a Unix listener and no separate
STATISTICS service, substitute your listener path and numeric upstream resolver.

```ini
[dns]
UNIXPATH = /absolute/private/dns.sock
PORT = 0
DNS_EXIT = 192.0.2.53

[statistics]
DISABLE = YES
```

See the [shared provider settings](../../adapters/dns-config-std/README.md#apple-provider-settings)
for site-local TCP forwarding and multicast.

Wait for the provider stop callback before reusing the instance. Native work
still pending or a worker panic prevents reuse. See the
[Apple DNS deployment checks](../../tools/ci/sdk-consumers/apple/README.md#dns-proxy-deployment).
