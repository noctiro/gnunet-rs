# DHT service host

Composes the DHT protocol owner with CORE, PILS, HELLO, local IPC and optional
direct-IP transport.

## Interfaces

| Boundary | Reference |
| --- | --- |
| Forwarded PUT policy | [Contract](API.md#put-path-size-truncation) |
| Unknown block types | [Contract](API.md#opaque-unknown-type-put-transit) |
| Reverse paths | [Contract](API.md#recent-reverse-routes-and-terminal-replies) |
| Direct IP and own HELLO | [Contract](API.md#direct-ip-composition-and-own-hello) |

## Configuration and integration

[Program configuration](../../apps/gnunet-service-dht/README.md) · [Host API](API.md).

The host selects the DHT core’s `shared-frame` and `builtin-blocks` features.
It allocates its 1 MiB Argon2 workspace when the first authenticated
revocation proof needs it and reuses that allocation for later proofs.

Local IPC allocates connection storage on admission and polls ready streams.
One native alarm serves the original first request, partial input and queued
output deadlines. Backpressured requests retain their input and deadlines.

The `startup` feature exposes `startup::serve_embedded`. It serves the same DHT
protocol on the node's private IPC path and uses the supplied local CORE, PILS,
PEERSTORE and TRANSPORT endpoints. Supply the node's NSE endpoint to consume
its live estimates. An absent NSE endpoint leaves the initial estimate in use
unless the configured direct-IP underlay supplies one. Complete the stop future
and keep the service running through retirement before stopping dependencies.

The `program` feature adds the standalone service's Resolver, process stop
signals and parent readiness. Both features use the same DHT driver.

The optional `sqlite` and `postgres` features add volatile DATACACHE backends.
The driver owns the bounded database worker. Both backends read rows incrementally
and apply the same result byte and row limits before copying data into the reply.
The DHT core retains query identity, validates returned rows and drops replies
for retired requests. See [service configuration](../../apps/gnunet-service-dht/README.md#datacache).

## API documentation

```sh
cargo doc -p gnunet-dht-service-host --no-deps --open
```
