# GNUnet node SDK

The [C ABI](include/gnunet_node.h) gives [Android](../android/README.md),
[Apple](../apple/README.md) and [OpenHarmony](../openharmony/README.md)
applications the same [embedded peer](../../adapters/node-std/README.md) as
Rust callers.

## Inputs and capabilities

Supply existing private state and IPC directories, a peer mode, and two
positive timeouts. The IPC path must fit the operating system's Unix
socket address. An optional absolute configuration file supplies the ordinary
GNUnet settings. An optional DNS list supplies at most 32 numeric endpoints in
preference order. Inputs are copied during `gnunet_node_start`.

Use `GNUNET_NODE_PEERS_LISTENING` to select any combination of numeric TCP,
IPv4 UDP and IPv6 UDP binds. Enable raw QUIC or HTTP/3 through `BINDTO` in
the corresponding section. Each profile binds a separate UDP socket. Select
at least one communicator through the bind fields or configuration file.

```ini
[communicator-quic]
BINDTO = 127.0.0.1:0

[communicator-http3]
BINDTO = 127.0.0.1:0
```

Use `GNUNET_NODE_PEERS_OUTBOUND_TCP` with empty bind fields for app-scoped
TCP dialing. This mode overrides configured peer listeners. Leave direct-IP
DHTU disabled. Local service IPC stays available. The startup functions accept
the same peer selection.

`gnunet_node_start` returns the worker handle. `gnunet_node_snapshot` reports
its current phase. Once `has_ready` is set, it also reports the original peer
identity, listener count and UNIX MTU (zero when disabled). Allocate
`listener_count` entries and call `gnunet_node_listeners` to copy all original
TCP, UDP, QUIC and HTTP/3 bindings. Each entry contains the actual bound port,
native IP address, and IPv6 scope and flow information. A short buffer is
rejected without a partial copy. Outbound TCP mode has an empty inventory.
On Unix hosts, configure [private UNIX datagrams](../../adapters/node-std/README.md#configuration-and-lifecycle)
through `[communicator-unix]` and `UNIXPATH`. The original readiness remains
readable through shutdown or failure. A failed worker exposes an immutable UTF-8
diagnostic of up to 4096 bytes through `gnunet_node_error`.

Call `gnunet_node_notify_network_change` from a host network callback to request
an address rescan on the starting or running worker. When the host also knows
the DNS servers for the current network, call `gnunet_node_set_dns_servers`
with the full list. This also requests a rescan. An empty list removes all
upstreams. Pending snapshots can coalesce and a new network may reuse the same
DNS addresses.

## Bootstrap HELLOs

Set `GNUNET_BOOTSTRAP_HELLO_DIR` to an absolute directory of trusted GNUnet
HELLO files when building an app SDK. The [shared asset builder](../../tools/ci/stage-bootstrap-hellos.sh)
writes `hellos.list` and `hellos/0000.hello` onward. It accepts up to 1024 files,
65535 bytes per file and 4 MiB total. App SDKs ship no HELLOs by default and do
not download any.

Install the resources to private storage and pass the resulting absolute path
as `bootstrap_data_dir` (or its platform wrapper's equivalent), separately from
the configuration file. Keep that generation unchanged until the last node
using it has stopped. The [PEERSTORE importer](../../adapters/node-std/README.md#configuration-and-lifecycle)
reads `hellos` and verifies the signed records.

## Rust GNS lookup

Rust applications can start the same worker with `GnNode::start` and the
[embedded node settings](../../adapters/node-std/README.md#configuration-and-lifecycle).
After `is_ready()`, `lookup_gns` sends the official GNS request to the worker's
private local socket. Supply the public starting zone and the requested record
type explicitly. The caller runs the future on Tokio with I/O and time enabled.

```rust
use gnunet_node_sdk::{
    GnNode,
    gns::{LocalOptions, LookupError, Parameters, RecordType, Reply, ZoneKey},
};
use std::time::Duration;

async fn lookup(node: &GnNode, zone: ZoneKey) -> Result<Reply, LookupError> {
    let request = Parameters::new(zone, RecordType::A, LocalOptions::NO_DHT);
    node.lookup_gns(request, b"www", Duration::from_secs(3)).await
}
```

Each lookup owns its connection until it receives a reply, fails, reaches its
deadline, or is dropped. Stopping the worker wakes pending lookups. An empty
reply is a successful response containing no records. `reply.records()` borrows
the retained frame, which can outlive the worker. Call `join` on a background
thread or blocking task to wait for worker shutdown.

## Application VPN

`gnunet_node_start_with_vpn` transfers an original node and a VPN control
handle. Run the controller on an application worker while waiting for node
readiness and during shutdown. Each configuration or packet command carries
its original token. Complete route commands after the operating system
finishes the exact install or removal. In descriptor mode, report successful
installation with `gnunet_vpn_install_descriptor`. The SDK makes a
close-on-exec duplicate during that call and retires it before the application
removes the platform interface. Application packet mode exchanges bounded
whole raw IP packets while retaining the same route and write receipts.

After preparing native arguments, call `gnunet_vpn_check_submission` with the
original install or write token immediately before invoking the platform.
`remaining_ms` is advisory. An expired or retired claim must not start an
effect; report absence or an unsent packet if nothing was submitted.
The original completion still owns native cleanup. A successful install
reported after expiry or retirement returns `GNUNET_VPN_RETIRED` and does
not activate the packet path.

Internet redirects use official REGEX exit discovery through the embedded
node. Specify `[vpn-rust] EXIT_DISCOVERY=configured` when supplying fixed
gateways in `CONFIGURED_EXITS`.
[Exit policy](../../apps/gnunet-service-vpn/CONFIGURATION.md#exit-discovery)

Establish upstream detour routing before
invoking `gnunet_node_start_with_vpn`.
When the deployment protects individual Unix sockets, use
`gnunet_node_start_with_protected_vpn`. The supplied callback borrows each
original Internet descriptor before it can be bound or used for traffic. A
valid context transfers at startup and is released after its last owner exits.
On permission loss, call `gnunet_vpn_fence` to stop packet admission before
requesting node stop. Drive the controller through actual native route
retirement, then join the node and release the original controller.
[C interface](include/gnunet_node.h)

## Ownership and deployment

Keep one owner for each handle. `gnunet_node_stop` is idempotent. Query the
original worker until it stops or fails, then consume the handle with
`gnunet_node_destroy`. Destruction also requests stop and joins the worker,
so run it on a background queue and exclude other accesses to that handle.

Build the static archive using the target's SDK toolchain.

```sh
cargo build --locked --release -p gnunet-node-sdk --target TRIPLE
```

The archive is named `libgnunet_node_sdk.a` on Unix targets.

The SDK build scripts stage the project license, [source notices](../../NOTICE.md)
and `THIRD_PARTY_LICENSES.txt` for the Cargo runtime dependencies of all packaged
slices. To package an archive manually, collect the same files with:

```sh
cargo xtask stage-sdk-licenses --output target/sdk-notices --target TRIPLE
```

Repeat `--target` for each packaged slice. Keep those notices with the SDK.
Supply separate notices for non-Cargo libraries or toolchain components that
your SDK redistributes.
