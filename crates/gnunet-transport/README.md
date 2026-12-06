# TRANSPORT

The `no_std` crate provides GNUnet communicator IPC and TNG codecs, direct
links, HELLO discovery and DV routing. The `alloc` feature adds the bounded
service engine. See the [engine API](API.md), [IPC host](../../adapters/transport-ipc-std/README.md)
and [service configuration](../../apps/gnunet-service-transport/README.md#configuration).

## Interfaces

- `direct::Link` combines address validation, FLOW credit and bounded
  reassembly for CORE and DV over a reliable carrier.
- `direct_discovery::Book` selects a provisioned peer's current addresses.
  Standalone HELLO imports require the address-binding signature profile.
  The [direct peer](../gnunet-direct-peer/README.md#discover-peer-addresses)
  can also attribute a normal-profile HELLO to its own authenticated sender.
- `dv::routes::Routes` uses caller-owned slots for routes, probes and replay
  sources. `direct_routes::Router` binds forwarding to live carrier generations.

## Configuration and integration

For direct CORE and DV output, pass one immutable `fingerprint::Original` or
`fingerprint::Buffer` from [gnunet-hash](../gnunet-hash/README.md) to `Link`
until the whole frame enters the carrier. Fragment retries reuse the cached
digest; whole CORE frames skip hashing.
