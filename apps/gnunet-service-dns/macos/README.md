# macOS DNS system extension

`gnunet-dns-proxy` runs the [Apple DNS provider](../../../adapters/apple-dns-provider-std/README.md)
as a system extension on macOS 15 or later. `gnunet-dns-control` manages it
from a signed containing application.

## Assemble the bundle

Build on macOS with the Swift toolchain and macOS 15 SDK or newer, then
assemble a new unsigned bundle:

```sh
MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release -p gnunet-service-dns --no-default-features \
  --features macos-dns-proxy --bin gnunet-dns-proxy

cargo xtask bundle-dns-proxy \
  --binary target/release/gnunet-dns-proxy \
  --output target/package/org.example.gnunet.dns-proxy.systemextension \
  --bundle-id org.example.gnunet.dns-proxy \
  --app-group ABCDE12345.org.example.gnunet \
  --version 1.0.0
```

Replace the example identifiers with those provisioned for the distribution.
`--app-group` is the full string present in the signed application-group
entitlement; the helper adds no team prefix. `--version` accepts three numeric
components and defaults to `1.0.0`. The output basename must equal
`<bundle-id>.systemextension`. Existing bundles and entitlements are not replaced;
an error after creation leaves the partial artifact for inspection.

The helper validates the input's Mach-O/universal executable headers and copies
it without execution. It writes:

| Path | Content |
| --- | --- |
| `Contents/MacOS/gnunet-dns-proxy` | Supplied executable. |
| `Contents/Info.plist` | System-extension metadata and native provider-class map. |
| `Contents/Resources/share/gnunet/config.d/` | Directory for explicit installation defaults. |
| Adjacent `<bundle-id>.entitlements` | Signing input, outside the extension bundle. |

Populate the defaults directory with the installation configuration required by
your deployment before signing. The helper does not copy a machine's GNUnet
configuration, sign the result or activate it.
The [Info.plist template](Provider-Info.plist.in) maps
`com.apple.networkextension.dns-proxy` to the exact Rust runtime class name
`GNUnetDNSProxyProvider`. The [entitlements template](Provider.entitlements.in)
requests `dns-proxy-systemextension` and the supplied application group.
The Info template also provides `NSSystemExtensionUsageDescription`, which Apple
requires for non-DriverKit system extensions.
[Usage description requirement](https://developer.apple.com/documentation/systemextensions/nssystemextensionusagedescriptionkey)

`NEMachServiceName` is `<app-group>.dns-proxy.<version>`. The entitled app
group prefixes the name; the version distinguishes upgrades.
[App-group mapping](https://developer.apple.com/forums/thread/776759),
[versioned-name discussion](https://developer.apple.com/forums/thread/779395)

## Containing application

Build the control executable with its AppKit management feature and assemble
an unsigned app with the provider binary built above:

```sh
MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release \
  -p gnunet-service-dns --no-default-features --features macos-dns-control \
  --bin gnunet-dns-control

cargo xtask bundle-dns-app \
  --control-binary target/release/gnunet-dns-control \
  --provider-binary target/release/gnunet-dns-proxy \
  --output 'target/package/GNUnet DNS.app' \
  --bundle-id org.example.gnunet \
  --provider-id org.example.gnunet.dns-proxy \
  --app-group ABCDE12345.org.example.gnunet \
  --version 1.0.0
```

The provider identifier must be a child of the application identifier. The app
contains the control executable and embeds the provider under
`Contents/Library/SystemExtensions/<provider-id>.systemextension`. Application
and provider signing inputs are adjacent to the app, outside both bundles.
The generated application metadata binds control to that provider identifier
and version. The builder checks and copies both Mach-O executables.

Use provisioned identifiers and matching signed team identities. Before signing,
populate the embedded provider's defaults and supply the appropriate application
and extension provisioning profiles. Sign the embedded extension and then the
containing application with their respective entitlements. The app requests
system-extension installation, DNS proxy management and the shared application
group.
[Installation entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.system-extension.install),
[network-extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)

## Unsigned release archive

The [desktop package workflow](../../../.github/workflows/desktop-packages.yml)
builds the unsigned archive natively for Intel and Apple silicon. To produce
the archive from a clean checkout on macOS with Python 3.11 or newer:

```sh
python3 -B tools/ci/desktop/macos_dns_app.py --target "$(rustc --print host-tuple)" \
  --output target/ci/macos-dns-app
```

`gnunet-dns-unsigned.zip` contains the app, the two signing inputs and license
notices. The build checks the single native slice and exact contents of each
executable, the app and provider metadata, and the archive after extraction.
`unsigned-package.json` records the source revision, target and archive digest.
The archive uses example identifiers. For signing and deployment, pass its two
extracted executables to the [bundle command](#containing-application) with the
provisioned identifiers.

## Stage and activate a signed application

On macOS, include the signed containing app when staging a matching node.

```sh
cargo xtask stage-node --jobs 1 --output target/gnunet-node \
  --macos-dns-app 'target/package/GNUnet DNS.app'
```

Both executables must contain the node's x86_64 or arm64 slice. Staging checks
all supplied slices, the outer and embedded code signatures, the matching
team, the declared provider ID and version, and the signed entitlements for the
shared application group. The input may contain up to 4096 ordinary files and
directories, 1 GiB total and 24 levels of nesting.

The result appears under `share/gnunet/providers/macos` with its input app name,
preserved bundle metadata and matching code directory hashes. Copy the whole app
into `/Applications` under the distribution's installation policy, then run the
signed control executable from that location.
[Apple deployment requirements](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) ·
[Apple DTS application requirement](https://developer.apple.com/forums/thread/776759)

```sh
'/Applications/GNUnet DNS.app/Contents/MacOS/gnunet-dns-control' status
'/Applications/GNUnet DNS.app/Contents/MacOS/gnunet-dns-control' \
  enable --config /absolute/path/node.conf
'/Applications/GNUnet DNS.app/Contents/MacOS/gnunet-dns-control' disable
'/Applications/GNUnet DNS.app/Contents/MacOS/gnunet-dns-control' remove
```

| Command | Native sequence |
| --- | --- |
| `status` | Load and show this application's saved DNS preferences. |
| `enable --config PATH` | Validate shared provider configuration, request extension activation, then load and save the owned DNS configuration enabled. Reload and check the saved state. |
| `disable` | Load the owned configuration, save it disabled without replacing vendor fields, then reload and check. |
| `remove` | Load and remove the owned configuration, then request extension deactivation. |

`enable` requires an absolute UTF-8 configuration filename. A result requiring
reboot stops the sequence before the preference save. `--replace` permits only
a strictly newer same-bundle/team extension with this app's exact packaged
version; default activation refuses replacement conflicts. Enabling a DNS
proxy can disable another application's proxy under the native manager's
contract.

`status` reports saved preferences, including malformed `GNUNET_CONFIG`
values. An owned configuration can still be disabled or removed. See the
[native management contract](../../../adapters/apple-dns-proxy/README.md#containing-application-management)
for preference ownership and callbacks.

`--timeout SECONDS` bounds the native command wait, defaults to 120 and accepts
1–3600. Expiry or application exit does not cancel a submitted native request.

Use the installed, signed application for the
[Apple DNS Proxy release checks](../../../spec/gnunet/external/RELEASE.md#application-sdks).

## Configuration

The containing application's `NEDNSProxyProviderProtocol.providerConfiguration`
must include `GNUNET_CONFIG` with a complete, readable absolute filename. Apple
passes that dictionary to the provider's startup options.
[Provider configuration contract](https://developer.apple.com/documentation/networkextension/nednsproxyproviderprotocol/providerconfiguration)

The provider loads `Contents/Resources/share/gnunet/config.d` before that
file. Configure listener and service access for the system extension's process
identity. Use the [shared provider settings](../../../adapters/dns-config-std/README.md#apple-provider-settings)
for flow limits, multicast, site-local TCP and diagnostics. NetworkExtension
supplies the application flows without TUN or PF setup.
