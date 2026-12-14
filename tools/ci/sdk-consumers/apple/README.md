# Apple SDK consumer

The Xcode `Consumer` scheme links the distributed `GNUnetNode` package into
an app and its Network Extension providers. `TunnelSystemExtension` builds
the Packet Tunnel provider as a macOS system extension. `WatchConsumer`
links the standalone Swift `GNUnetGNSClient` product. See the
[Apple SDK target profiles](../../../../platform/apple/README.md#build-and-import).

## Build the app and extensions

Build or download the [Apple Swift package archive](../../../../platform/apple/README.md#build-and-import).
From the repository root, run:

```sh
archive=$(platform/apple/build-sdk.sh --archive)
bash tools/ci/sdk-consumers/apple/verify.sh "$archive"
```

Add `--intel-simulator` to both commands to include the Intel simulator slice.
Add `--visionos` or `--tvos` to both commands to include that platform's
device and simulator slices. Use `--macos` for native macOS and `--mac-catalyst`
for Mac Catalyst, or `--all-platforms` for every profile.
With a full node archive, pass `--family ios|visionos|tvos|mac` to link
only that family's consumers. The iOS family checks the iPhone and iPad
bundle and both simulator architectures; `--family mac --native-only`
checks native macOS and Mac Catalyst for the host architecture.
The verifier extracts the archive into a fresh consumer directory under
`target/apple/` and checks the app and selected embedded extensions for each
architecture, Mach-O platform, minimum OS and device family. On native macOS it
also links the Developer ID Packet Tunnel system extension.
With no family filter it also checks the watch app against the client package
included in the node archive, using the watchOS device and simulator SDKs.
Use `--output DIRECTORY` to select a new output directory.
The build is unsigned. Use the same project with your signing team and
profiles for deployment.

## Run the Mac apps

Add `--run-native` to run the selected macOS and Mac Catalyst apps for the
host architecture. Use an archive built with `--macos`, `--mac-catalyst`, or
`--all-platforms`. Use `--native-only` to link and run just those Mac apps.
The probe starts and stops the node without opening windows or loading
extensions. The first launch verifies TCP on IPv4 loopback and UDP on both IP
families. The second uses outbound TCP and reports an empty listener inventory
while retaining the same peer identity.
Both use the same private state and IPC directories. Evidence is under `native/`.

## Run the simulator app

On an Apple silicon host, add `--run-simulator` to the verifier command.
It creates a fresh iPhone and iPad in sequence using the newest available
iOS runtime for each device family that meets the app's minimum OS version.
Set `GNUNET_IOS_SIM_RUNTIME` to pin the runtime for both families, or set
`GNUNET_IOS_SIM_DEVICE_TYPE` to run only one iPhone or iPad model. Both take
identifiers from `xcrun simctl list runtimes --json`. With `--visionos` the
verifier also runs the app on an Apple Vision Pro simulator. It prefers a
runtime matching the selected `xrsimulator` SDK's major and minor version,
then the newest compatible runtime. `GNUNET_VISIONOS_SIM_RUNTIME` and
`GNUNET_VISIONOS_SIM_DEVICE_TYPE` override automatic selection. On visionOS,
installation and data container lookup each have a 300 s deadline; shutdown
has a 240 s deadline. If either preparation command times out, the verifier
retries once on a fresh simulator only after deleting the original device.
The first attempt's logs use the `install-timeout` or `container-timeout`
prefix if retried.
With `--tvos` the verifier runs on an Apple TV simulator, using
`GNUNET_TVOS_SIM_RUNTIME` and `GNUNET_TVOS_SIM_DEVICE_TYPE` as overrides.
An unavailable or incompatible choice fails the probe. Use the native Mac
probe for Catalyst.

The [consumer profile table](ci-profiles.tsv) supplies the workflow matrix,
live verification and replay. The watchOS job packages and tests the standalone
GNS archive. The node jobs share one package archive. Ordinary Quality runs
keep it for seven days; rerun all jobs to rebuild it if it expires before a retry.

Runtime discovery retries once on a 120 s timeout. A failed inventory query
does not trigger a download. With `--install-missing-simulator-runtimes`, the
verifier uses Xcode to install a missing arm64 runtime and rechecks its
inventory before linking. Explicit
runtime or device overrides must already be available. Without the flag, use
installed runtimes.

The simulator runs the app without extensions. Each launch is requested once.
If `simctl launch` succeeds or times out after 240 seconds, the verifier waits
up to 45 seconds for that launch's receipt. A matching, successful receipt and
successful app termination are required even when the command times out. A
nonzero exit fails the launch. For setup or launch failures, inspect
`simulator/<family>/simulator.log` and, when available, `system-tail.log`
for the last 64 KiB of device logs.

Pass `--retain-replay` to also record the archive
and results in `consumer.json` after all checks pass. Test extension lifecycles
on a signed deployment.
If device deletion fails, use the reported workspace path with
`xcrun simctl --set "$workspace/Devices" shutdown all` and
`xcrun simctl --set "$workspace/Devices" delete all` before removing it.

## Replay the CI evidence

Use a strict Quality run or a manual Apple native SDK run with
`retain-replay` enabled. Download `GNUnetNode.zip` and `GNUnetGNSClient.zip`
as-is. Extract each `apple-sdk-consumer-evidence-*` artifact into a directory
named after its artifact. Copy each receipt SHA-256 from its CI job summary.
If a job's archive has expired, start a new run to rebuild it. From a clean
checkout of the candidate commit, run with Python 3.11 or newer and a POSIX shell:

```sh
python3 -B tools/ci/sdk-consumers/apple/replay.py \
  --downloads "$DOWNLOADS" --revision "$CANDIDATE_COMMIT" \
  --node-archive "$NODE_ARCHIVE" --gns-archive "$GNS_ARCHIVE" \
  --receipt-sha256 "ios=$IOS_SHA256" --receipt-sha256 "visionos=$VISIONOS_SHA256" \
  --receipt-sha256 "tvos=$TVOS_SHA256" --receipt-sha256 "watchos=$WATCHOS_SHA256" \
  --receipt-sha256 "mac-arm64=$MAC_ARM64_SHA256" --receipt-sha256 "mac-x86_64=$MAC_X86_64_SHA256"
```

Replay needs no Xcode installation. See the
[release criteria](../../../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification)
for signed device and extension coverage.

## Run the signed device app

Install the archive-linked `Consumer` with your signing identity on an iPhone,
iPad, Apple Vision Pro or Apple TV. On the development Mac, use a fresh token
for each launch. The app creates its state and IPC directories inside its
container and reports readiness and retirement to the console.

```sh
TOKEN=$(uuidgen | tr -d '-' | tr '[:upper:]' '[:lower:]')
xcrun devicectl device process launch --terminate-existing --console \
  --device "$APPLE_DEVICE" "$CLIENT_BUNDLE_ID" -- --gnunet-lifecycle-probe "$TOKEN"
```

End the console session after the `GNUNET_NODE_LIFECYCLE` receipt. Save both
console logs and verify the two tokens and the unchanged peer identity:

```sh
python3 tools/ci/sdk-consumers/apple/lifecycle.py \
  first.log "$FIRST_TOKEN" second.log "$SECOND_TOKEN"
```

If `devicectl` cannot launch on the target OS, use the Xcode Run scheme with
`--gnunet-lifecycle-probe` and the token as separate launch arguments. Save the
debugger console output, stop the app and repeat with a fresh token.

The app uses its caches directory for state on tvOS. On each platform, run the
provider checks separately from the app lifecycle probe.

### Check multiple windows and compatibility mode

Run the signed `Consumer` app on iPad with the `--gnunet-window-lifecycle`
launch argument. Tap **Inspect node** and record the peer and bound addresses.
Open another window and background the first. Inspect the remaining window;
the peer and ports must stay the same. Background the whole app, then resume
it and confirm readiness with the same peer identity. The app allows multiple
scenes on iPadOS. For iPhone and iPad app compatibility, select the
**Designed for iPhone & iPad** destination on an Apple silicon Mac or Apple
Vision Pro in Xcode. Run the signed iOS app and record each host separately
from the native macOS, Mac Catalyst and visionOS builds.

## Run the watch app

Build or download the standalone [GNS client archive](../../../../platform/apple/README.md#remote-gns):

```sh
archive=$(platform/apple/build-sdk.sh --gns-client --archive)
bash tools/ci/sdk-consumers/apple/verify.sh "$archive" --family watchos --run-simulator
```

The verifier links both device ABIs and runs the app in a temporary Apple
Watch simulator. The probe uses a private loopback HTTPS fixture with a CA trusted in
that simulator only. It checks a known A record, an empty answer, an unknown
name and cancellation before a request. Pin the runtime or device type using
`GNUNET_WATCHOS_SIM_RUNTIME` or `GNUNET_WATCHOS_SIM_DEVICE_TYPE`.

Open `WatchConsumer/WatchConsumer.xcodeproj` from the verifier's output.
Follow the [signed watch instructions](WatchConsumer/README.md#try-a-signed-lookup)
for each server in the [release criteria](../../../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification).

## Packet Tunnel deployment

Use a team with the Packet Tunnel capability and provisioning profiles for both
bundle identifiers. The extension identifier uses the containing application's
identifier as its prefix. The VPN configuration comes from the host application
or managed deployment. Its `NETunnelProviderProtocol` selects the extension
identifier and supplies the server address as NetworkExtension metadata.
On native macOS the `Consumer` scheme uses the App Store app extension format.
Developer ID distribution uses the [system extension target](#developer-id-system-extension).
[Apple extension setup](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider) ·
[Apple deployment profiles](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

The fixture's `providerConfiguration` accepts:

| Key | Value |
| --- | --- |
| `upstreamInterface` | Required. `wifi`, `wiredEthernet` or `cellular`. |
| `upstreamDnsServers` | Optional numeric DNS endpoints for GNUnet on the qualified path. |
| `tunnelDnsServers` | Optional numeric DNS addresses for NetworkExtension settings. |
| `ipv4ExcludedRoutes`, `ipv6ExcludedRoutes` | Optional arrays of numeric CIDR prefixes chosen by the deployment. |
| `configurationFile`, `bootstrapDataDirectory` | Optional absolute paths readable inside the extension's sandbox. |

Keep the outbound routes outside the GNUnet tunnel prefixes, including after
path changes. On tvOS the fixture uses the extension's purgeable cache.
See the [Packet Tunnel lifecycle](../../../../platform/apple/README.md#packet-tunnel-node).

### Developer ID system extension

Open the verifier's `Consumer.xcodeproj` with a package built using `--macos`.
Build the `TunnelSystemExtension` scheme for native macOS. Set the target's
`PRODUCT_BUNDLE_IDENTIFIER` to the provisioned provider identifier and
`GNUNET_TUNNEL_APP_GROUP` to its full signed application group, including the
team prefix. This group also prefixes the Mach service name in `Info.plist`.
Use the Developer ID signing identity and provisioning profile authorized for
`packet-tunnel-provider-systemextension`.

Embed `<provider-id>.systemextension` under the containing macOS app's
`Contents/Library/SystemExtensions`. Sign the extension before signing the app;
use the same team for both. The containing app requests
`com.apple.developer.system-extension.install` and the Developer ID Packet
Tunnel entitlement. Submit an `OSSystemExtensionRequest` for the provider ID,
then configure `NETunnelProviderProtocol.providerBundleIdentifier` with that ID
after activation succeeds. Use the provider configuration above with paths
accessible to the system extension.
[Installing a system extension](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)

## DNS Proxy deployment

Sign the containing app and both extensions with the
[SDK deployment requirements](../../../../platform/apple/README.md#dns-proxy-provider).
For a per-app test, install the consumer as a managed app and give it the same
`DNSProxyUUID` as the proxy. Use a supervised device for device-wide tests.

Set `AppBundleIdentifier` to the signed consumer's bundle identifier
(`org.gnunet.sdk.link-probe` in this project) and select its DNS Proxy extension
(`org.gnunet.sdk.link-probe.dns-proxy`). On iOS, iPadOS and visionOS 27 and later, use the
[`com.apple.configuration.network.dns-proxy` declaration](https://developer.apple.com/documentation/devicemanagement/networkdnsproxy)
with a `VisibleName` and the extension ID in `ProviderComposedIdentifier`. On
earlier supported releases, use the
[`com.apple.dnsProxy.managed` payload](https://developer.apple.com/documentation/devicemanagement/dnsproxy)
with the extension ID in `ProviderBundleIdentifier`.

The DNS Proxy extension bundles [dns.conf](DnsProxyProvider/dns.conf). Before
building and signing for the device, replace `192.0.2.53` with the lab's numeric
UDP resolver and choose an unused loopback listener port. Exercise a startup
using the signed default by omitting `GNUNET_CONFIG`, then select another bundle
resource with a managed override.

Use the [site-local TCP fixture](../../../../tests/native-fixtures/apple-dns/README.md#app-extension-client)
for probe setup, route cases and separate client, responder and provider logs.
The consumer already declares `NSLocalNetworkUsageDescription`.
