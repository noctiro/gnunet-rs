# Native platform adapter

Native socket, process, filesystem, identity, locale and device primitives used by the host adapters. Platform calls and unsafe ABI handling stay behind these ownership boundaries.

## Interfaces

| Boundary | Reference |
| --- | --- |
| Filesystem | [Anchored operations](API.md#anchored-filesystem-operations) |
| Processes | [Unix command leases](API.md#unix-command-leases), [Windows process ownership](API.md#windows-process-ownership) |
| Network observations | [Contract](API.md#interface-snapshots-and-datagrams) |
| OS randomness and the portable entropy port | [Contract](API.md#entropy) |
| Locale and calendars | [Contract](API.md#locale-readers) |
| Native provider loading | [Contract](API.md#native-library-references) |

## Integration

Enable the `socket-io` feature for source-directed datagrams, BSD routing
sockets or protected Windows AF_UNIX listeners and account probes.
`helper-runtime` provides standalone helpers with process-local credentials,
output and stop signals where supported. `raw-nat` adds reversal-helper socket
operations; the Linux TUN helper needs only `helper-runtime`.
On Linux, this crate owns checked namespace descriptors and kernel Netlink I/O.

The [API reference](API.md) documents native capabilities, errors and resource
ownership. Shared composition rules are in [Architecture](../../ARCHITECTURE.md).

## API documentation

```sh
cargo doc -p gnunet-native --all-features --no-deps --open
```
