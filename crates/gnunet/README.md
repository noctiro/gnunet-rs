# gnunet Rust API

The public facade re-exports protocol engines and optional native adapters.
The default `portable` profile exposes the portable engines and stays `no_std`.
With default features disabled, only the shared types, wire formats, resource
contracts and portable client codecs are selected. Pick the engines, allocation
and native adapters you need in [Cargo.toml](Cargo.toml).

## Add a source dependency

For an application beside this checkout:

```toml
[dependencies]
gnunet = { path = "../gnunet-rs/crates/gnunet", default-features = false }
```

Add the required features to that dependency, for example
`features = ["official-statistics"]` for the native STATISTICS IPC adapter on Unix and Windows.
Enabling a feature exposes its API; it does not start services or supply their
configuration, sockets or runtime drivers.

## API paths

| Area | Examples |
| --- | --- |
| Shared formats/types | `gnunet::wire`, `gnunet::types`, `gnunet::resources` |
| Bandwidth | `gnunet::types::Bandwidth` for byte rates and TRANSPORT preferences; `gnunet::resources::BandwidthTracker` for caller-clocked quota accounting and optional excess notices. The separate native adapter `gnunet_transport_application_host::Application::preference_request` sends an explicit rate and priority on suggestion or cancellation. No automatic traffic shaping is enabled. |
| Crypto/artifacts | `gnunet::crypto`, `gnunet::session_crypto`, `gnunet::hello`, `gnunet::gnscrypto` with `portable` or their individual features |
| GNS ciphertext verification | `gnunet::gnscrypto` with `gnscrypto-verify` for public keys, labels, queries and signatures; `gnscrypto` adds payload sealing and opening |
| Pure engines | `gnunet::core`, `gnunet::transport`, `gnunet::tcp`, `gnunet::udp`, `gnunet::statistics` with `portable` or their individual features |
| Service clients | `gnunet::clients`; individual native clients use their feature gates |
| CADET | `cadet`, `cadet-service` and `cadet-peer-engine` select the portable client, local service and peer engine. Their native counterparts are `official-cadet-client`, `official-cadet-server` and `official-cadet-peer-engine`. See the [adapter](../../adapters/cadet-std/README.md). |
| DHT | `official-dht-client` exposes `gnunet::clients::dht` for queries, publication, monitors and HELLO reads. `official-dht-hello-offer` adds [verified HELLO submission](../../adapters/dht-client-std/README.md#public-interface). |
| GNS lookup client | `gnunet::clients::gns` with `gns-client`; `official-gns-client` adds native IPC |
| Native FS | `gnunet::fs_host` with `official-fs-client` for IPC, `official-fs-network` for publication, or `official-fs-extraction` for offline metadata. Combine the last two for automatic preparation and file-bound unindex. See the [FS host](../../adapters/fs-std/README.md). |
| Protocol translation | `pt` exposes DNS packet and CADET frame codecs; `pt-discovery` adds signed exit advertisements, and `pt-alloc` adds the bounded engine |
| DNSSTUB | [`gnunet::dnsstub_host`](../../adapters/dnsstub-std/README.md) with `official-dnsstub` for caller-driven DNS datagrams |
| DNS interception | [`gnunet::dns_service`](../../adapters/dns-service-std/README.md) with `official-dns-server` for packet devices and helpers; [`gnunet::apple_dns_provider`](../../adapters/apple-dns-provider-std/README.md) with `official-apple-dns-provider` for NetworkExtension flows on macOS, iOS, iPadOS and visionOS |
| Native CLIENT transport | `gnunet::client_host` with `official-client` on Unix and Windows |
| Native SERVICE runtime | `gnunet::service_runtime` with `official-service` for listeners, IPC and clocks |
| Native TRANSPORT IPC | [`gnunet::transport_ipc_host`](../../adapters/transport-ipc-std/README.md) with `official-transport-ipc` for accepted streams and engine effects; `official-transport-server` adds service composition |
| Child startup | `gnunet::service_startup` with `official-service-startup` for inherited resources, readiness and parent control |
| Windows child supervision | `gnunet::windows_service_supervisor` with `official-windows-service-supervisor` for process creation, readiness from the original child and detached re-exec |
| Native ARM | `gnunet::arm_client_host` with `official-arm-control` for control, monitoring and local launch; `gnunet::arm_service_host` with `official-arm-server` for supervision |
| Process-wide Resolver driver | `gnunet::resolver_broker` with `official-resolver-broker` on Unix and Windows |
| Native STATISTICS IPC clients | `gnunet::official_statistics` with `official-statistics` on Unix and Windows |
| Native STATISTICS service | `gnunet::official_statistics::server` with `official-statistics-server` on Unix and Windows |
| Native PEERSTORE host | `gnunet::peerstore_host` with `official-peerstore-server` for durable service or `official-peerstore-bootstrap` for signed HELLO import |
| Native SET and CONSENSUS services | `gnunet::set_host`, `seti_host`, `setu_host` and `consensus_host` with their `official-*-server` features on Unix and Windows |

The [library source](src/lib.rs) and [client exports](src/clients.rs) show the full
module/feature mapping. Individual crates and adapters document operation-level
contracts.

## Feature selection

- Use the default `portable` profile for caller-storage codecs and pure engines,
  or disable default features and select individual engines such as `fs`, `core`, and `transport`.
- `alloc` enables owned state in selected engines where offered. Domain-specific
  allocation features also select the engine they extend.
- `session-hpke` exposes standard X25519 HPKE envelopes through
  `gnunet::session_crypto`. `session-crypto` selects all [session primitives](../gnunet-session-crypto/README.md),
  including Elligator, CAKE and the TCP and UDP ciphers.
- `secretsharing-fair` adds the Paillier operations for the reference [FAIR
  transcript](../gnunet-secretsharing/README.md#fair-construction).
  Distributed key generation selects it through `official-secretsharing-keygen`.
  The IPC client, decryption adapter and installed service do not need it.
- `pils` exposes the portable client; `pils-service` adds the allocation-free service
  included in `portable`. For native use, select `official-pils-client` for IPC or
  `official-pils-server` to run the service. The `official-pils-identity-read`,
  `official-pils-identity-store` and `official-pils-local-key` features expose the
  corresponding [file and key operations](../../adapters/pils-std/README.md).
- Native features such as `official-statistics` and
  `official-dht-client` add their selected host adapters. Their module paths
  and feature names are shared by Unix and Windows; each adapter documents
  its native handle, device and library requirements.
- Use the service executables in [apps/](../../apps/) when a process entry point
  is required. The facade itself does not launch a node stack.

`official-unix-communicator` requires native Unix datagram sockets and remains
Unix-only. Its `unix-communicator` packet codec is portable. TLS and OIDC features
also require their native cryptography build prerequisites.

## Driving operations

Pure engines emit effects for caller-supplied ports. Native owners document their
required clock, endpoint, polling and cleanup contracts. Preserve operation/source
identity through partial IO and canceled waits. Keep local write, remote result
and durable commit outcomes distinct; unknown mutations are not retry permission.

From the workspace root:

```sh
cargo check -p gnunet --no-default-features --locked
cargo check -p gnunet --no-default-features --features official-statistics --locked
cargo doc -p gnunet --no-deps --locked
```

See [architecture](../../ARCHITECTURE.md) for ownership rules and
[implementation status](../../IMPLEMENTATION_STATUS.md) for open capabilities.
