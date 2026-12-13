# GNUnet foreground node

`gnunet-node` runs the [Rust node composition](../../adapters/node-std/README.md)
as one foreground process. It uses the same local services and peer protocols as
the application SDK. A shell or a native supervisor provides the service account
and its private directories.

## Run

Build with `cargo build --locked --release -p gnunet-node` from the repository
root, or use the [staged desktop prefix](../../tools/xtask/node/README.md).
The example assumes `gnunet-node` is on `PATH`. For a local build, use
`./target/release/gnunet-node` instead.

Prepare two distinct directories owned by the running account. IPC may be a
child of the state directory. Use mode `0700`
on Unix or an owner-only ACL on Windows. Keep the IPC directory path short enough
for native Unix sockets. For a private listening node on Unix:

```sh
root=$(mktemp -d /tmp/gnunet-node.XXXXXXXX)
mkdir -m 700 "$root/state" "$root/ipc"
gnunet-node --state-directory "$root/state" --ipc-directory "$root/ipc" \
  --tcp-bind 127.0.0.1:0 --udp4-bind 127.0.0.1:0
```

Select TCP, UDP or a communicator from `--config`. Repeat `--tcp-bind` to set
one numeric address per family, or use `--tcp-dual-stack` with one nonzero
wildcard port. For UDP, select `--udp4-bind`, `--udp6-bind`, or both. All
explicitly selected listeners are required. For IPv6 only, use
`--tcp-bind '[::1]:0' --udp6-bind '[::1]:0'` in the example. Port zero requests an
ephemeral port. See [node configuration](../../adapters/node-std/README.md#configuration-and-lifecycle)
for configuring multiple QUIC or HTTP/3 listeners.
For [IPv6 link-local TCP](../../adapters/tcp-communicator-runtime-std/README.md#protocol-and-ownership-layers),
include a local interface index, for example `--tcp-bind '[fe80::1%7]:2086'`.
`--outbound-tcp` selects TCP dialing only. It disables all configured peer
listeners, excludes explicit bind options and requires IP DHTU to be disabled.

## Configuration and lifecycle

- `--config FILE` loads one explicit GNUnet configuration.
- On Linux, `--require-storage-mount PATH` requires an existing non-root mount
  and places both private directories strictly below it on the same mount.
  Supply absolute paths without symlinks or nested mounts. The startup check
  uses the original directory descriptors and requires Linux mount IDs
  (`statx`, Linux 5.8 or later). Keep the mount and its namespace stable until
  the node stops.
- `--bootstrap-data-directory PATH` selects the data directory containing
  packaged `hellos`.
- The default `system-dns` feature uses system DNS on Linux, macOS, Windows and
  FreeBSD. Use `--system-dns` to require it explicitly. Builds without this
  feature start without upstream DNS unless given a server.
- Repeat `--dns-server ADDRESS:PORT` to use ordered numeric upstreams instead.
  IPv6 addresses use brackets and can include a numeric scope.
- Use `--no-dns` to start without upstream DNS. `--system-dns`, `--no-dns`
  and a list of `--dns-server` values are mutually exclusive.
- With the default `nat-reversal` feature, use `--nat-helpers-directory PATH`
  to select the installed observer and sender from one trusted absolute directory.
- `--startup-timeout-ms` sets one budget from configuration loading through
  readiness (default: 30000 milliseconds). A blocked system call can return
  after this deadline; the node will then fail startup rather than report
  readiness. `--drain-timeout-ms` sets the TRANSPORT drain budget (default:
  10000 milliseconds).

Linux, Android and OpenHarmony standard systems use rtnetlink notifications.
macOS and FreeBSD use a read-only routing socket. Both sources report
interface, address and default-route changes. Windows uses IP Helper's
interface, unicast-address and route change subscriptions. Notifications
trigger existing interface scans. After a temporary failure the node
reopens the subscription with capped backoff and requests a scan on loss
and restoration. Timed scans continue during recovery and on systems that
deny or lack the subscription. System DNS handles its own network policy.
[Resolver backends](../../adapters/resolver-std/README.md#platforms-and-entry-points)

The foreground process writes `READY` with its agreed peer identity and
the comma-separated bound endpoints of each communicator. SIGINT and SIGTERM on Unix and native console events
on Windows request retirement. The process writes `STOPPED` after its local
owners retire. A stop before readiness reports `STOPPED before-ready`.

## Query the embedded Resolver

As the account running the node, point `gnunet-resolver` at its private IPC
directory. In the client configuration file, set `[resolver] UNIXPATH` to
the absolute path of the node's `resolver` socket, then run:

```sh
gnunet-resolver -c FILE --reverse 127.0.0.1
```

## NAT reversal

The staged desktop prefix places `gnunet-helper-nat-server` and
`gnunet-helper-nat-client` under `lib/gnunet/libexec`. Windows uses the same
names with the `.exe` suffix. The deployment keeps both executables and their
directory under administrator control and supplies their native raw-socket
authority. Add the helper-directory option to the service arguments to opt in.
The node supervises the helpers through its private NAT service.
Build with `--no-default-features --features system-dns` to omit helper
supervision while retaining desktop DNS and ordinary NAT discovery.
[NAT helper contract](../../adapters/nat-std/README.md#embedded-service)

## System services

Use the service recipe for your target from the
[staged prefix](../../tools/xtask/node/README.md#deploy-as-an-operating-system-service).
The recipes select a dedicated service account and separate state and IPC
directories. They run the same executable as foreground mode.

- [Linux systemd](../../platform/linux/node/README.md) uses `--systemd`
  followed by the node options. It sends native readiness and stop notifications
  to the original `NOTIFY_SOCKET`.
- [Windows Service Control Manager](../../platform/windows/node/README.md) uses
  `--windows-service` followed by the node options. The service publishes
  running and stopped states to SCM.
- [macOS launchd](../../platform/apple/macos/node/README.md) and
  [FreeBSD rc.d](../../platform/freebsd/node/README.md) run the foreground
  command. Use the node's readiness output to confirm local service startup.
