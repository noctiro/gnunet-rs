# UDP communicator host

Native replay journals and datagram sockets for the GNUnet UDP communicator. The `transport` feature adds TRANSPORT IPC, multi-peer driving and discovery; `pils-identity` adds provenance-bound identity selection.

## Interfaces

| Boundary | Reference |
| --- | --- |
| Replay journals | [Contract](API.md#replay-state) |
| Sockets and operation owners | [Contract](API.md#datagram-and-driver-ownership) |
| Platform mechanisms | [Contract](API.md#native-platforms) |
| Discovery retirement | [Contract](API.md#discovery-retirement) |

## Configuration and integration

[Program configuration](../../apps/gnunet-communicator-udp/README.md) · [Host API](API.md).

## API documentation

```sh
cargo doc -p gnunet-udp-communicator-host --no-deps --open
```
