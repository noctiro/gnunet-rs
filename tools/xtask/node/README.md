# Native node staging

`cargo xtask stage-node` builds and stages a relocatable native prefix for
Linux, macOS, Windows or FreeBSD. Run it from the repository root.
See the [node SDK](../../../platform/sdk/README.md) for application bindings.

```sh
cargo xtask stage-node --output target/gnunet-node --jobs 1
```

The prefix places public commands in `bin`, services and helpers in
`lib/gnunet/libexec`, defaults in `share/gnunet/config.d`, and license texts and
[source notices](../../../NOTICE.md) in `share/doc/gnunet`. Choose a new output
directory; staging publishes the complete prefix without overwriting an entry.
Supply any separate notices for externally provided components you redistribute.

Omit `--target` for the toolchain's host definition. Select a different Rust
target triple with `--target TRIPLE` when its Rust target and native linker are
available. Use the target platform's packaging tools to preserve Unix
executable modes when distributing a prefix assembled on Windows.

## Desktop archives

Run [Desktop node packages](../../../.github/workflows/desktop-packages.yml)
to qualify the archives for a candidate revision. Each runner builds and tests
the extracted archive on its native host. See the
[release criteria](../../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification)
and [probe guide](../../ci/desktop/README.md). The `desktop-evidence-*` artifacts
contain `package.json`, `service.json` and available logs, including on failure.

The workflow publishes `desktop-candidate.json` after matching every required
archive to both passing native receipts from the candidate commit. The manifest
records the SHA-256 of each archive and receipt. Before signing or distributing
the archives, use a clean checkout of the release commit and download all three
inputs from the same trusted workflow run:

- Place the original `desktop-candidate.json` in `target/desktop-candidate/`.
- Place the archive files directly in `target/desktop-candidate/archives/`.
- Unpack each evidence artifact into
  `target/desktop-candidate/evidence/desktop-evidence-<profile>/`.

Set `manifest_sha256` to the digest printed in that run's **Verify desktop
release candidate** job summary. Obtain it separately from the downloaded
files; hashing the downloaded manifest cannot authenticate its origin. Run
from the repository root with Python 3.11 or newer:

```sh
python3 -I -B tools/ci/desktop check-candidate target/desktop-candidate \
  --manifest-sha256 "$manifest_sha256"
```

Linux, macOS and FreeBSD produce tar.gz archives; Windows produces ZIP
archives. Extract the single `gnunet-node` directory on the corresponding
platform.

Linux and FreeBSD archives include the [GNUnet URI handler](../../../apps/gnunet-uri/README.md)
at `share/applications/gnunet-uri.desktop`. For a custom prefix, add its
`share` directory to the desktop session's `XDG_DATA_DIRS` and its `bin`
directory to `PATH`. To select it as the default handler, run
`xdg-mime default gnunet-uri.desktop x-scheme-handler/gnunet`.

On all four desktop platforms the installed defaults route `.pin.gns.alt` and
`.gnunet.gns.alt` to the public zone keys from GNUnet's `tlds.conf`.
`gnunet-uri` and `gnunet-qr` dispatch `gnunet://gns/` links to NAMESTORE.
To import a link, select an existing local ego with `[namestore] URI_IMPORT_EGO`
in the handler's configuration. See [URI handler configuration](../../../apps/gnunet-uri/CONFIGURATION.md).

## Target deployment images

Use a clean checkout of the same release commit on each disposable, exclusive
deployment image. On Unix, use Python with `tarfile.data_filter` (Python 3.11.4
or newer). Copy the original manifest, selected archive and its CI
evidence directory in the layout above; the other archives are not needed on
this host. Use the manifest digest from the original CI job summary and the
recorded image build or snapshot ID.
For example, on an x86-64 Linux image:

```sh
python3 -I -B tools/ci/desktop qualify-deployment target/desktop-candidate \
  --manifest-sha256 "$manifest_sha256" \
  --profile x86_64-unknown-linux-gnu --image-id "$image_id" \
  --output target/desktop-deployment
```

Qualification runs against a private copy of the verified archive. Keep
`deployment.json`, `foreground/` and `service.log` with the candidate inputs.
Record the receipt SHA-256 separately, for example in the deployment job log.

From a clean checkout of the candidate revision, verify the frozen evidence
without starting the node or installing a service:

```sh
python3 -I -B tools/ci/desktop check-deployment target/desktop-candidate \
  --manifest-sha256 "$manifest_sha256" \
  --profile x86_64-unknown-linux-gnu --image-id "$image_id" \
  --evidence target/desktop-deployment --receipt-sha256 "$receipt_sha256"
```

Use the receipt digest recorded at qualification time. The command verifies
one profile and image at a time.

For release review, collect one verified deployment per required archive profile
under `target/desktop-deployments/<profile>/`. Write an `index.json` in
`target/desktop-deployments/` with one object per profile: `profile`, `image_id`
and `receipt_sha256` (the SHA-256 independently recorded by the deployment run).
Record the finished index's SHA-256 separately from the evidence bundle. Use
the digest from the evidence collector and the manifest digest from the
original CI summary:

```sh
python3 -I -B tools/ci/desktop check-deployments target/desktop-candidate \
  --manifest-sha256 "$manifest_sha256" --index-sha256 "$index_sha256" \
  --evidence target/desktop-deployments
```

Keep separate receipts for additional images under the same profile.

Use an image with the intended runtime dependencies and no compiler or SDK
added for the probe. On Unix, the manager check needs root through `sudo -n`
when invoked as a regular user. On Windows it needs elevated PowerShell 7,
local NTFS state, and no existing `gnunet-node` service. The probe temporarily
registers a service. Discard the image after testing; Windows service-owned
state is retained on it.

## Deploy as an operating-system service

Each desktop prefix includes the selected platform's service assets and
deployment instructions in `share/gnunet/service`. For Linux, macOS and
FreeBSD, the service definition uses the final install location selected by
`--install-prefix` (default `/usr/local`), independent of the staging path
selected by `--output`. For example:

```sh
cargo xtask stage-node --output target/gnunet-node --install-prefix /opt/gnunet --jobs 1
```

Use an absolute Unix path with normalized components made up of letters,
digits, dots, underscores, plus or hyphens. Windows uses the executable path
given when registering the service, so it does not take `--install-prefix`.
Follow the staged `README.md` to
prepare the service account, state and IPC directories, and install the
manager configuration. The manager runs `bin/gnunet-node` (or
`bin/gnunet-node.exe`) in the foreground with the host's system DNS policy
by default. See the [node options](../../../apps/gnunet-node/README.md#configuration-and-lifecycle)
to select explicit upstreams or disable DNS.

| Target | Service manager and deployment guide |
| --- | --- |
| Linux | [systemd](../../../platform/linux/node/README.md), [NixOS](../../../platform/linux/nixos/README.md) |
| macOS | [launchd](../../../platform/apple/macos/node/README.md) |
| FreeBSD | [rc.d](../../../platform/freebsd/node/README.md) |
| Windows | [Service Control Manager](../../../platform/windows/node/README.md) |

Clients of the embedded Resolver run as the service account and use a separate
configuration file pointing `[resolver] UNIXPATH` at the node's IPC directory
with `resolver` appended. The staged ARM-managed configuration selects its own
per-user socket.

## Stage a system image input

`stage-node-image` builds the foreground `gnunet-node` for an Android image,
an OpenHarmony standard-system image or HiSpark Taurus Linux small system.
It stages the executable, licenses and matching build and init files. Supply
the Rust target and product cross-linker configuration before staging. The
default build limit is one job.

```sh
cargo xtask stage-node-image --target aarch64-linux-android \
  --output target/gnunet-node-android-system
cargo xtask stage-node-image --target aarch64-unknown-linux-ohos \
  --policy /path/to/node-image.json --output target/gnunet-node-ohos-system
cargo xtask stage-node-image --profile openharmony-small-linux \
  --target armv7-unknown-linux-musleabi --policy /path/to/taurus-node.json \
  --output target/gnunet-node-taurus
```

Standard images accept the Rust targets in the [Android profile](../../../platform/android/sdk-profile.properties)
or the [OpenHarmony ABI table](../../../platform/openharmony/abis.tsv). The
Taurus recipe requires the ARM musl target shown above.
Android uses the [vendor recipe](../../../platform/android/system/README.md)
and the product's `vendor_gnunet` account. OpenHarmony requires a JSON policy
with the product's actual IDs, domain and part registration. Replace the
example policy values with the corresponding board allocations.

```json
{
  "uid": 3401,
  "gid": 3401,
  "selinux_context": "u:r:gnunet_node:s0",
  "part": "gnunet_node",
  "subsystem": "custom",
  "state_directory": "/data/gnunet/state",
  "ipc_directory": "/data/gnunet/ipc",
  "peer_mode": "outbound-tcp"
}
```

`peer_mode: "listening"` requires one or both of `udp4_bind` and `udp6_bind`,
plus either a numeric `tcp_bind` or a nonzero `tcp_dual_stack` port.
`config_file` and `bootstrap_data_directory` select immutable paths under
`/system`. `dns_servers` accepts explicit numeric IP and port pairs.
The generated init command must fit its 20-argument and 64-byte-per-argument
limits.

The [OpenHarmony standard-system recipe](../../../platform/openharmony/system/README.md)
describes product registration, storage and the stop contract. The
[HiSpark Taurus small-system recipe](../../../platform/openharmony/system/small-linux/README.md)
uses separate policy paths and supplies the required Linux `/storage` mount.
Each image integrator supplies the service identity and applicable product policy.

The default system image builds the node without NAT helper supervision.
Add `--include-nat-helpers` to enable it, stage both native ICMP traversal
helpers for the same target and select their directory in the generated init
command. The Android recipe installs the pair in `/vendor/bin` and the
OpenHarmony recipe installs it in `/system/bin`. This selection uses two
OpenHarmony init arguments. The board supplies executable capabilities and
SELinux policy for the pair. The HiSpark Taurus profile always omits the helpers.

With the target's native tools configured, run
`cargo xtask check-image-products --target TRIPLE` to check both node helper
modes and the two helper executables.

## Run the staged ARM-managed services

On a POSIX shell:

```sh
export GNUNET_PREFIX="$PWD/target/gnunet-node"
export GNUNET_BASE_CONFIG="$GNUNET_PREFIX/share/gnunet/config.d"
export PATH="$GNUNET_PREFIX/bin:$PATH"
config="$GNUNET_PREFIX/share/gnunet/node.conf"
gnunet-arm -c "$config" -s
gnunet-statistics -c "$config"
gnunet-arm -c "$config" -e
```

On Windows PowerShell:

```powershell
$env:GNUNET_PREFIX = (Resolve-Path target/gnunet-node).Path
$env:GNUNET_BASE_CONFIG = Join-Path $env:GNUNET_PREFIX share/gnunet/config.d
$env:Path = "$env:GNUNET_PREFIX\bin;$env:Path"
$config = Join-Path $env:GNUNET_PREFIX share/gnunet/node.conf
gnunet-arm.exe -c $config -s
gnunet-statistics.exe -c $config
gnunet-arm.exe -c $config -e
```

The environment selects the staged binaries and defaults. The explicit `-c`
file supplies local overrides independently of the standard user configuration.
Use a separate copy of `node.conf` for local overrides. The profile creates
per-user Rust state and owner-only IPC sockets. To run multiple local nodes,
give each an independent `GNUNET_DATA_HOME` and `GNUNET_RUNTIME_DIR` in its
configuration.

## Peer connections and platform components

The bundled ARM communications configuration listens on loopback. Override the
TCP and UDP bind addresses for connections from other hosts. ARM starts CADET
with the node so it can take part in peer discovery before a local client opens
a channel. By default the prefix includes the
[official bootstrap HELLO](hellos/UPSTREAM.md) under
`share/gnunet/hellos`, and PEERSTORE verifies and imports it on startup. Set
`--hello-dir PATH` to replace it with the HELLO URI files in an administrator-selected
directory, or `--no-hellos` to omit the files and disable their startup import
in the staged defaults. These options are mutually exclusive. Packages that
contain the public HELLO can dial its addresses when outbound TCP is enabled;
use `--no-hellos` or private inputs for isolated staging and begin with fresh
peer storage. To add an individual contact, use
[gnunet-hello](../../../apps/gnunet-hello/README.md).

On GNU Linux the staged `lib` contains the three NSS loader names. System
activation follows the [NSS deployment guide](../../../adapters/gns-nss-std/README.md#loader-artifact-and-administrator-configuration).
The [macOS DNS provider](../../../apps/gnunet-service-dns/macos/README.md) and
[Windows WFP driver](../../../platform/windows/wfp-driver/README.md#package-preparation)
use platform-specific activation.

On macOS, include an externally signed DNS containing app with
`--macos-dns-app APP.app`. Staging checks that both components support the node
architecture and verifies the signed app before and after copying it to
`share/gnunet/providers/macos`. Deploy the complete staged app from
`/Applications`. [macOS DNS activation](../../../apps/gnunet-service-dns/macos/README.md#stage-and-activate-a-signed-application)

Include a prepared Windows WFP package in the node prefix with `--wfp-package`.

```sh
cargo xtask stage-node --target x86_64-pc-windows-msvc --jobs 1 \
  --output target/gnunet-node-windows --wfp-package target/wfp/package
```

Supply the matching `gnunet-wfp-driver.sys`, `gnunet-wfp-driver.inf` and signed
`gnunet-wfp-driver.cat` together. The selected Windows target may be x64 or
ARM64. Staging checks the package structure and preserves the three files
under `share/gnunet/providers/windows/wfp`. Windows verifies the catalog's
signature, trust and file associations during deployment. Follow the
[WFP package preparation guide](../../../platform/windows/wfp-driver/README.md#package-preparation)
for installation and activation.

## Message catalogs

Use `--locale-dir PATH` to include compiled GNU GNUnet message catalogs.
The input uses the installed locale layout
`<locale>/LC_MESSAGES/gnunet.mo`. Staging copies the catalogs into
`share/locale`, where commands and services select them from the original
locale environment. Compile source translation files with GNU `msgfmt` before
staging. [Catalog selection](../../../adapters/program-std/NATIVE-CONTRACT.md#installed-message-catalogs)

## Linux testing tools

The Linux prefix includes `gnunet-testing-netjail-launcher` and its command
helper. [Netjail usage](../../../apps/gnunet-testbed/README.md#linux-netjail-launcher)

## Optional service profiles

Profiles are installed in `share/gnunet/profiles`. Add the selected files to your
copy of `node.conf` while keeping `GNUNET_BASE_CONFIG` pointed at the bundled
`config.d`. An `@INLINE@` directive takes a literal filename, including spaces,
without quotes or environment expansion. Place local settings after the imports
to override them. Restart ARM with the amended `-c` file to load its new service
registry. Use the same `-c` file for clients and for starting individual services.
For profiles that require explicit start, run `gnunet-arm -c "$config" -i SERVICE`
after configuring the service and its dependencies.

```ini
@INLINE@ /absolute/path/to/gnunet-node/share/gnunet/profiles/quic.conf
@INLINE@ /absolute/path/to/gnunet-node/share/gnunet/profiles/regex.conf
```

| Profile | Effect when included |
| --- | --- |
| `quic.conf`, `http3.conf` | Start the selected communicator with an ephemeral loopback port. To configure a TLS identity, set `KEY_FILE` and `CERT_FILE`; see the [certificate command](../../../apps/gnunet-transport-certificate-creation/README.md). |
| `unix-communicator.conf` | Register the test UNIX datagram communicator on Linux, macOS and FreeBSD. Give parallel test nodes separate runtime directories and start each communicator with `gnunet-arm -c "$config" -i communicator-unix`. See the [wire and trust constraints](../../../adapters/unix-communicator-std/README.md#wire-format-and-platform-constraints). |
| `regex.conf`, `sets.conf`, `rps.conf` | Register REGEX, generic SET and SETI, or RPS on owner-local endpoints. SETU is in the base defaults. |
| `abd.conf`, `reclaim.conf` | Register the respective credential service. Applications supply local IDENTITY egos through the normal interfaces. |
| `consensus.conf` | Register CONSENSUS and its generic SET dependency. |
| `scalarproduct-ecc.conf`, `scalarproduct-paillier.conf` | Select one variant for the node's shared Alice and Bob endpoints. Both profiles include SETI. |
| `messenger.conf`, `conversation.conf` | Register Messenger with durable history, or Conversation call signaling. The [Conversation command](../../../apps/gnunet-conversation/README.md) configures audio separately. |
| `nat-auto.conf` | Register the proposal service for [`gnunet-nat-auto --auto`](../../../apps/gnunet-nat-auto/README.md#configuration-and-examples). |
| `hostlist.conf` | Start `hostlist` explicitly to publish on loopback port 8080. Configure other [HOSTLIST roles](../../../apps/gnunet-daemon-hostlist/README.md#roles-and-configuration) in `[hostlist] OPTIONS`. |
| `rest.conf` | Start `rest` explicitly after PILS initializes the state directory. The profile uses loopback port 7776, [Basic authentication](../../../apps/gnunet-rest-server/README.md#authentication-and-native-startup) and RECLAIM on demand. |
| `dns.conf` | Register [DNS interception](#dns-interception). |
| `dns2gns.conf` | Set `[dns2gns] OPTIONS` to `-d ADDRESS` for a numeric recursive resolver, then start `dns2gns` explicitly on loopback port 15353. See the [gateway configuration](../../../apps/gnunet-dns2gns/README.md#configuration-and-invocation). |
| `gns-proxy.conf` | Set `[gns-proxy] PROXY_CACERT` using the [CA command](../../../apps/gnunet-gns-proxy-setup-ca/README.md#credential-publication), then start `gns-proxy` explicitly on loopback port 7777. |
| `bcd.conf` | Start `bcd` explicitly on loopback port 8888. See the [PDF and QR tools](../../../apps/gnunet-bcd/CONFIGURATION.md#listener-and-tools). |
| `secretsharing.conf` | Register [SECRETSHARING](../../../apps/gnunet-service-secretsharing/README.md#operations-and-ownership) with CONSENSUS and SET. |
| `pt.conf` | Configure and start [PT](../../../apps/gnunet-daemon-pt/README.md#configuration) explicitly. Include `dns.conf` for interception and `vpn.conf` for address translation. |
| `exit-dns.conf`, `exit-ip.conf` | Select one [EXIT profile](../../../apps/gnunet-daemon-exit/CONFIGURATION.md#startup-and-configuration). DNS EXIT needs a resolver but no TUN; IP EXIT includes REGEX and requires a packet device. Start `exit` explicitly. |
| `vpn.conf` | Select a [VPN device](../../../apps/gnunet-service-vpn/CONFIGURATION.md#device-selection) and [exit discovery](../../../apps/gnunet-service-vpn/CONFIGURATION.md#exit-discovery), then start `vpn` explicitly. Include `regex.conf` when using REGEX discovery. |

### DNS interception

Include `dns.conf` and set `[dns] DNS_EXIT` to the numeric unicast address of
the resolver that should receive upstream queries. Set `[gns] INTERCEPT_DNS=YES`
if GNS should handle intercepted queries. Keep DNS clients and the service on
the same configured IPC endpoint. The profile leaves backend and routing
options unset so the service applies its native defaults.

Deploy the [Linux transparent ingress](../../../apps/gnunet-service-dns/README.md#linux-transparent-ingress),
[Windows driver](../../../apps/gnunet-service-dns/README.md#windows-automatic-interception)
or [macOS DNS extension](../../../apps/gnunet-service-dns/macos/README.md) before
starting the service. macOS starts the provider through the OS. On FreeBSD,
the staged profile leaves the [receiving path](../../../adapters/dns-service-std/NATIVE_BACKENDS.md#freebsd-receiving-path)
inactive.

On Linux and Windows, start DNS with `gnunet-arm -c "$config" -i dns` when ARM
runs under the account authorized to use the provider. For a different account,
invoke `gnunet-service-dns` from the staged `lib/gnunet/libexec` directory with
`-c PATH` and run its local phase clients under the same account.
