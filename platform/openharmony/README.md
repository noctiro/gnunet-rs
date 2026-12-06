# GNUnet for OpenHarmony apps

`GnNode` runs the [node SDK](../sdk/README.md) in an ArkTS `ThreadWorker`
for Stage-model apps on the OpenHarmony standard system.

For a foreground executable managed by the system image, use the
[standard-system recipe](system/README.md) or the
[HiSpark Taurus Linux small-system recipe](system/small-linux/README.md).

## Native build

Use an OpenHarmony Public SDK native component for your build host, CMake,
Ninja, Python 3 and the Rust targets below. The public native build workflow uses the
OpenHarmony 6.1 Public SDK 6.1.0.31 (API 23). [OpenHarmony release downloads](https://github.com/openharmony/docs/blob/master/zh-cn/release-notes/OpenHarmony-v6.1-release.md#从镜像站点获取) · [OpenHarmony Rust targets](https://doc.rust-lang.org/rustc/platform-support/openharmony.html)

| OpenHarmony ABI | Rust target |
| --- | --- |
| `arm64-v8a` | `aarch64-unknown-linux-ohos` |
| `armeabi-v7a` | `armv7-unknown-linux-ohos` |
| `x86_64` | `x86_64-unknown-linux-ohos` |

From the repository root with `OHOS_NATIVE` set to the extracted `native`
directory, install the Rust targets and run the build script.

```sh
rustup target add $(sh platform/openharmony/build-sdk.sh --rust-targets)
sh platform/openharmony/build-sdk.sh
```

Pass ABI names such as `arm64-v8a` to build a subset. The builder prints
the absolute source HAR directory under `target/openharmony/`. The native
libraries link the C++ runtime statically; use the same mode for the app's
other native libraries. Set `GNUNET_OHOS_BUILD_JOBS` to set concurrency.
The [SDK workflow](../../.github/workflows/openharmony-sdk.yml) uses the
[pinned SDK and tools](sdk-release.json) and checks the system-image binaries.

## App integration

Place the generated directory at `./gnunet_node` in a Stage-model application
project that targets OpenHarmony 6.1 (API 23). Add
`{ "name": "gnunet_node", "srcPath": "./gnunet_node" }` to `modules` in the
project's `build-profile.json5`. Set the product's
`app.products[].buildOption.strictMode.useNormalizedOHMUrl` to `true` so the
worker URL resolves relative to the packaged `GnNode.ets`. [Hvigor project settings](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/ide-hvigor-build-profile-app/) · [OpenHarmony Worker paths](https://github.com/openharmony/docs/blob/master/en/application-dev/arkts-utils/worker-introduction.md#file-url-rules-in-stage-model)

Add a local dependency in the entry module's `oh-package.json5`.

```json5
{
  "dependencies": {
    "gnunet_node": "file:../gnunet_node"
  }
}
```

Install dependencies with OHPM in the application project. Use the matching
DevEco command-line tools to build a `.har` from the project's root.

```sh
ohpm install --all
hvigorw assembleHar --mode module -p module=gnunet_node@default \
  -p product=default --no-daemon
```

To consume the assembled `.har` in another project, point the entry module's
dependency at the archive and keep normalized OHM URLs enabled.
Select only application ABIs present in the library. The library declares
`ohos.permission.INTERNET`; the app declares `ohos.permission.GET_NETWORK_INFO`
for VPN startup or default-network observation. Build and sign the app's HAP
in its own project for device installation. [HAR libraries](https://github.com/openharmony/docs/blob/master/en/application-dev/quick-start/har-package.md) · [Hvigor build commands](https://developer.huawei.com/consumer/en/doc/HarmonyOS-Guides/ide-command-line-building-app/) · [HAP signing](https://github.com/openharmony/docs/blob/master/en/application-dev/quick-start/hap-package.md)

## Package checks

With OHPM, Hvigor, JDK 17 and Python 3.11 or later, verify a source module
downloaded from the workflow. The OpenHarmony SDK home must contain the
[pinned API](sdk-release.json) directory with its application build components
and `ark_disasm`. The verifier uses this API level for the consumer project.

```sh
python3 tools/ci/sdk-consumers/openharmony/verify_consumer.py /path/to/source-har \
    --sdk-home /path/to/openharmony-sdk
```

Use `--check-source` instead of `--sdk-home` for a source-only check without
application tools. The consumer expects the full [ABI profile](abis.tsv).
Use `--source-sha256` with the digest from the packaging job when verifying
a CI download. The `gnunet-openharmony-consumer-unsigned-hap` artifact contains
the HAP and `consumer.json`; record its receipt digest from the original CI
summary.

## Signed consumer lifecycle

Download the HAP and its receipt from the same CI artifact. Sign the HAP with
a release provisioning profile accepted by the selected test device. Use the
clean checkout from that CI run and the receipt SHA-256 recorded in its summary.
The consumer uses the application context's bundle-wide
`filesDir` and `cacheDir`, which must pass the node's private-directory check.
Keep both HAPs. Run the lifecycle probe from the repository root with the
device's explicit `hdc` connect key and a new results directory:

```sh
mkdir -p target/openharmony/device
results=$(mktemp -d target/openharmony/device/lifecycle.XXXXXXXX)
python3 tools/ci/sdk-consumers/openharmony/run_device.py \
    hdc "$connect_key" "$unsigned_hap" "$signed_hap" "$results" \
    --consumer-receipt "$consumer_receipt" --receipt-sha256 "$ci_receipt_sha256"
```

Use an exclusive test device without an existing `org.gnunet.consumer`
installation or concurrent installer. The probe checks for identical signed
content, exercises listening and outbound modes, and checks DNS updates,
shutdown and preserved identity. Keep the result directory and record the
printed `device.json` digest separately.

On a clean checkout of the same candidate, replay the retained evidence with
Python 3.11 or later and Git:

```sh
python3 tools/ci/sdk-consumers/openharmony/replay_device.py \
    --revision "$candidate_commit" --consumer-receipt "$consumer_receipt" \
    --receipt-sha256 "$ci_receipt_sha256" --device-receipt-sha256 "$device_receipt_sha256" \
    --unsigned-hap "$unsigned_hap" --signed-hap "$signed_hap" --evidence "$results"
```

Replay checks the original candidate, signed content, and recorded lifecycle
without contacting the device. VPN protection and descriptor retirement require
separate [device qualification](../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification).

## Optional trusted bootstrap HELLOs

Install [packaged HELLOs](../sdk/README.md#bootstrap-hellos) from the source
HAR's raw resources before starting the node:

```typescript
import { GnNode, IncludedHellos, ListeningPeers } from 'gnunet_node';

const bootstrapDataDir = await IncludedHellos.install(context.resourceManager, context.filesDir);
const node = await GnNode.launch({
  stateDir,
  ipcDir,
  bootstrapDataDir,
  peers: new ListeningPeers('127.0.0.1:0', '127.0.0.1:0'),
  startupTimeoutMs: 15000,
  drainTimeoutMs: 5000
});
```

## Lifecycle

Use existing private state and IPC directories with short Unix socket paths.
Release installs can use the application context's bundle-wide directories.
If module context or debug provisioning creates group-accessible directories,
provide private paths instead. `configFile` accepts an absolute path;
`dnsServers` accepts space-separated numeric endpoints.

Use `ListeningPeers(tcpBind, udp4Bind, udp6Bind)` for listeners and omit unused
binds. `ListeningPeers()` reads binds from the configuration file.
Use `OutboundTcpPeers` for [dial-only mode](../sdk/README.md#inputs-and-capabilities).
`snapshot.listeners` exposes the initial inventory with network-order IP octets
and numeric IPv6 scope and flow information.

```typescript
import { GnNode, ListeningPeers, NodePhase } from 'gnunet_node';

const node = await GnNode.launch({
  stateDir,
  ipcDir,
  peers: new ListeningPeers('127.0.0.1:0', '127.0.0.1:0'),
  startupTimeoutMs: 15000,
  drainTimeoutMs: 5000
});

const snapshot = await node.snapshot();
if (snapshot.phase === NodePhase.Ready) {
  for (const listener of snapshot.listeners) {
    console.info(`Transport ${listener.transport} IPv${listener.family} port ${listener.port}`);
  }
}
```

`launch()` schedules native startup. Use `snapshot()` to observe readiness or
failure and `notifyNetworkChange()` for a rescan. Use `requestStop()` to observe
retirement, then await `close()` to join the worker. Keep the handle for the
lifetime of its owning app or ability.

## VPN extension resource ownership

`GnNode.launchVpn()` runs the descriptor provider in a dedicated
`VpnExtensionAbility` process on API 22 and later. Use the same `NodeOptions.peers`
selection as for `launch()`. Retain the node at extension scope and close it
before returning the extension's resources.

```typescript
import { GnNode } from 'gnunet_node';

const node = await GnNode.launchVpn(options, context, {
  routeInterface,
  maximumPacket: 1500
});
await node.close();
```

The app owns extension consent and process isolation. The SDK reserves the
process and awaits `protectProcessNet()` before native startup. Native VPN
starts are exclusive. The process stays dedicated to this profile after
retirement because the framework supplies no process-unbind receipt.
[Official process protection](https://github.com/openharmony/docs/blob/master/en/application-dev/reference/apis-network-kit/js-apis-net-vpnExtension.md#protectprocessnet22)

VPN startup observes the default network for rescans. Pass
`upstreamNetwork: { allowUnencryptedDns: true, onError }` to also use qualified
physical-network DNS. Otherwise the observer preserves application-selected
upstreams. `dnsAddresses` configures the VPN interface separately. See
[live DNS](#live-dns-and-default-network-ownership).

Supply the deployed interface name and a `maximumPacket` from 576 to 1500
bytes. Rust duplicates the nonblocking vNIC descriptor returned by
`VpnConnection.create()`. The framework keeps the original.

`close()` requests native retirement, services its original removal command,
waits for `VpnConnection.destroy()` to confirm absence, and joins the Worker.
A failed destroy leaves the process reserved. Await explicit close while the
extension lifecycle permits. The void `onDestroy()` callback can initiate
cleanup. [Extension lifecycle](https://github.com/openharmony/docs/blob/master/en/application-dev/reference/apis-network-kit/js-apis-VpnExtensionAbility.md)

## Live DNS and default-network ownership

`await node.setDnsServers(['192.0.2.53:53', '[fe80::53%4]:53'])` replaces the
upstreams of a starting or ready node. An empty list clears them. Use up to
32 numeric endpoints, with numeric IPv6 scopes. Accepted updates request a
rescan and may coalesce.

An application can opt into the system default-network observer:

```typescript
await node.followDefaultNetwork({
  allowUnencryptedDns: true,
  onError: (error: Error): void => { console.error(error.message); }
});
```

Declare `ohos.permission.GET_NETWORK_INFO` for the observer. Pass
`allowUnencryptedDns: false` for path-only observation with manual DNS.
With automatic DNS enabled, manual updates are rejected. The public
`ConnectionProperties` API does not report encrypted DNS policy, so only opt in
when ordinary DNS is permitted. An observer failure requests stop and reaches
`onError`; `close()` waits for network unregistration and worker retirement.
[OpenHarmony network connection API](https://github.com/openharmony/docs/blob/master/en/application-dev/reference/apis-network-kit/js-apis-net-connection.md#netconnection)

A handoff or loss clears the old automatic list. The observer reads the system
default, which excludes VPN and is independent of application network binding.
It does not bind the node to that network. Automatic lists accept up to 32
endpoints and 4096 ASCII bytes. For unscoped link-local endpoints, the SDK uses
the default network's interface index or omits the endpoint if no interface
exists.
[System default network](https://github.com/openharmony/docs/blob/master/en/application-dev/reference/apis-network-kit/js-apis-net-connection.md#connectiongetdefaultnet)
