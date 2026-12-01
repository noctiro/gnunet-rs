# iOS SDK consumer

The Xcode `Consumer` scheme links the distributed `GNUnetNode` package into an
iOS app and its Packet Tunnel and DNS Proxy app extensions. Both extensions
enable extension-safe API checking. The app and Packet Tunnel target iOS 15
and later. The DNS Proxy targets iOS 18 and later.

## Build the app and extensions

Build or download the [iOS Swift package archive](../../../platform/ios/README.md#build-and-import).
From the repository root, run:

```sh
archive=$(platform/ios/build-sdk.sh --archive)
bash tools/ci/ios-sdk-consumer/verify.sh "$archive"
```

Add `--intel-simulator` to both commands to include the Intel simulator slice.
The verifier extracts the archive into a fresh consumer directory under
`target/ios/` and checks the app and both embedded extensions for each selected
device and simulator architecture. The unsigned build checks packaging and
linkage without developer credentials. Signing and provisioning use the same
consumer project with a deployment team's own identities and profiles.

## Run the simulator app

On an Apple silicon host with the iOS 18.5 simulator runtime, add
`--run-simulator` to the verifier command. It creates a fresh iPhone 16
simulator and installs a separate copy of the built app with the extensions
removed. The app starts the packaged node, waits for readiness, updates the
DNS list and stops the worker. A second app launch reuses the state directory
and must report the same peer identity. The verifier records both lifecycle
receipts and the simulator log in the consumer directory under `target/ios/`.
The extensions are still checked for linkage; their native lifecycle requires
signed deployment on a device.

## Packet Tunnel deployment

Use a team with the Packet Tunnel capability and provisioning profiles for both
bundle identifiers. The extension identifier uses the containing application's
identifier as its prefix. The VPN configuration comes from the host application
or managed deployment. Its `NETunnelProviderProtocol` selects the extension
identifier and supplies the server address as NetworkExtension metadata.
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

The provider admits only a satisfied path with the requested interface type.
The deployment establishes the original outbound routes and keeps them outside
the GNUnet tunnel prefixes, including after path changes. Qualify routing,
signed installation and native resource retirement on the target device.
[Packet tunnel lifecycle](../../../platform/ios/README.md#packet-tunnel-node)

## DNS Proxy deployment

Sign the containing app and both extensions. The DNS Proxy extension's
provisioning profile must authorize the `dns-proxy` Network Extension entitlement.
Use the supervised device profile for device-wide DNS or an MDM per-app
profile whose `DNSProxyUUID` matches the targeted managed apps. Set
`AppBundleIdentifier` to `org.gnunet.sdk.link-probe` and
`ProviderBundleIdentifier` to `org.gnunet.sdk.link-probe.dns-proxy`.
Supply `GNUNET_CONFIG` through `ProviderConfiguration`.
[SDK configuration](../../../platform/ios/README.md#dns-proxy-provider) ·
[Apple deployment profiles](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment#Deploying-a-DNS-proxy-provider) ·
[Apple DNS Proxy payload](https://support.apple.com/guide/deployment/dns-proxy-payload-settings-dep500f65271/web)
