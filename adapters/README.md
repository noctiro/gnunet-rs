# Native adapters

Adapters connect the [core engines](../crates/README.md) to native resources.
See [Architecture](../ARCHITECTURE.md) for ownership and dependency rules.

## Shared infrastructure

| Boundary | Guide |
| --- | --- |
| Native files, processes, locale and network primitives | [Native adapter](native-std/README.md) |
| Listeners, credentials, framing, clocks and process supervision | [Service runtime](service-runtime/README.md) |
| Process preparation, activation and readiness | [Service startup](service-startup/README.md) |
| Commands, logging and bounded file/stdio work | [PROGRAM](program-std/README.md) |
| Configuration and anchored publication | [CONFIG](config-std/README.md) |
| Local X.509 credentials and TLS negotiation | [Certificate keys](certificate-std/README.md), [Rustls provider](rustls-provider/README.md) |
| Client connections and name resolution | [CLIENT](client-std/README.md), [Resolver](resolver-std/README.md), [system DNS](system-dns-std/README.md), [broker](resolver-broker-std/README.md) |
| In-process peer composition | [Embedded peer](node-std/README.md) |
| Durable storage | [Snapshots](snapshot-std/README.md), [PostgreSQL connections](postgres-std/README.md) |

## Domain hosts

| Area | Guides |
| --- | --- |
| Transport | [TRANSPORT service](transport-service-std/README.md), [IPC host](transport-ipc-std/README.md), [colocated PEERSTORE runtime](transport-peerstore-std/README.md), [DV via PILS](transport-dv-pils-std/README.md), [CORE](core-std/README.md), [CADET](cadet-std/README.md) |
| Communicators | [TCP runtime](tcp-communicator-runtime-std/README.md), [UDP runtime](udp-communicator-runtime-std/README.md), [QUIC/HTTP3](quic-communicator-std/README.md), [Unix](unix-communicator-std/README.md) |
| Storage | [DATASTORE](datastore-std/README.md), [FS](fs-std/README.md), [PEERSTORE](peerstore-std/README.md), [STATISTICS](statistics-std/README.md), [SQLite](sqlite-std/README.md) |
| Naming | [GNS service](gns-service-std/README.md), [GNS lookup API](gns-api-std/README.md), [NAMESTORE](namestore-std/README.md), [NAMESTORE storage](namestore-storage/README.md), [NAMECACHE](namecache-std/README.md), [ZONEMASTER](zonemaster-std/README.md), [zone import](zoneimport-std/README.md) |
| DNS and routing | [DNS service](dns-service-std/README.md), [DNSSTUB](dnsstub-std/README.md), [Apple DNS provider](apple-dns-provider-std/README.md), [Apple DNS Proxy binding](apple-dns-proxy/README.md), [Windows WFP](wfp-dns-std/README.md), [DNS2GNS](dns2gns-std/README.md), [TUN](tun-std/README.md), [VPN](vpn-std/README.md), [EXIT](exit-std/README.md), [PT](pt-std/README.md) |
| Discovery | [DHT](dht-std/README.md), [NAT](nat-std/README.md), [RPS](rps-std/README.md), [NSE](nse-std/README.md), [NSE proof storage](nse-proof-std/README.md), [HOSTLIST](hostlist-std/README.md) |
| Multi-party operations | [SET](set-std/README.md), [SETI](seti-std/README.md), [SETU](setu-std/README.md), [CONSENSUS](consensus-std/README.md), [SCALARPRODUCT](scalarproduct-std/README.md), [SECRETSHARING](secretsharing-std/README.md) |
| Calls and messaging | [Conversation](conversation-std/README.md), [audio](conversation-audio-std/README.md), [Messenger service](messenger-std/README.md), [Messenger API](messenger-api-std/README.md) |
| Identity and credentials | [PILS](pils-std/README.md), [IDENTITY](identity-std/README.md), [RECLAIM](reclaim-std/README.md), [DID](did-std/README.md), [REVOCATION](revocation-std/README.md), [OIDC signing](oidc-signing-std/README.md) |
| Supervision and test environments | [ARM client](arm-client-std/README.md), [ARM service](arm-service-std/README.md), [Windows service supervisor](windows-service-supervisor/README.md), [TESTBED](testbed-std/README.md) |

## Integration

Use the [application guides](../apps/README.md) for configuration and
the [test guide](../tests/README.md) for native checks.
