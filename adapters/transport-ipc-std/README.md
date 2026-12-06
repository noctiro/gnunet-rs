# TRANSPORT IPC host

Drives the [TRANSPORT engine](../../crates/gnunet-transport/README.md) over
native IPC with caller-supplied discovery and storage.

## Interfaces

- [Framing and storage](API.md#native-framing-and-storage)
- [Native retirement](API.md#original-native-retirement-observations)

## Configuration and integration

See [program configuration](../../apps/gnunet-service-transport/README.md) for
standalone deployment and the [colocated runtime](../transport-peerstore-std/README.md)
for shared TRANSPORT and PEERSTORE.

## API documentation

Run `cargo doc -p gnunet-transport-ipc-host --no-deps --open` for Rust signatures.
