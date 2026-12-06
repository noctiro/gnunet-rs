# Standard DHT SERVICE

`gnunet-service-dht` uses the common SERVICE configuration/options, selected `-L`/`-l` Logger/Reporter and explicit daemon/parent control. It prepares TCP/inherited listeners before USER and completes new Unix listeners with configured access after identity selection. The native DHT owner shares one Broker/SharedClock for the enabled selectors. PILS supplies the public identity and signatures. The GNUnet underlay enables CORE/NSE/PEERSTORE/TRANSPORT; IP-only startup does not require their connections. No private key is read by this app; when CORE is enabled its identity must agree with PILS.

## Native startup and lifetime

Unix owns descriptor transfer and identity changes; Windows owns native
activation/bootstrap, SID verification and qualified parent registration. Both
entries drive the same foreground and real DHT host. Native stop subscriptions
and one bounded parent acknowledgement retain their original owners.

READY stdout is completely flushed only after host readiness, and only then notifies the original parent. Stop, parent/signal failure, Logger, Resolver and host failures retain the same owner through physical close and a once-captured native drain target. Clock failure cannot suppress original CORE source-return retirement. Forced/expired cleanup preserves unresolved prefixes and fails instead of claiming completion. Independent output, Resolver-close and logging errors retain the typed report.

The official DHT bucket/cache/try-connect configuration is consumed; additional `dht-rust` resource limits are explicit. Registry-only revocation settings are used only when both WORKBITS and EPOCH_DURATION exist.

In `[dht-rust]`, `MAX_CLIENT_OUTPUT_FRAMES` and `MAX_CLIENT_OUTPUT_BYTES`
bound each local client's send queue (defaults: 32 frames and 1 MiB).
Set a nonzero frame count and allow at least 65,535 bytes for one maximum
GNUnet frame. A partially written frame remains charged until it completes.

## DATACACHE

`[dhtcache] DATABASE = heap` is the default. The standard executable also
supports `sqlite` and `postgres`. Each database backend can be omitted at
build time by disabling its feature.

```ini
[dhtcache]
DATABASE = sqlite

[datacache-sqlite]
IN_MEMORY = YES
```

Omit `IN_MEMORY` or set it to `NO` for SQLite-managed temporary storage.
The SQLite cache has no persistent database path. Both modes start empty each
time the service starts.

```ini
[dhtcache]
DATABASE = postgres

[datacache-postgres]
CONFIG = postgres:///gnunet
```

The example shows the default PostgreSQL connection string. See
[PostgreSQL connections](../../adapters/postgres-std/README.md#configure-a-connection)
for authentication, TLS and deadlines. Use a write-capable session with the
database's `TEMP` privilege and a direct connection or session-mode pool.
The cache lives in a temporary table and starts empty on reconnect and service
restart. Neither SQL backend keeps a second cache in the DHT heap.

`[dhtcache] QUOTA` bounds the volatile payload cache. `[dht-rust] CACHE_RECORDS`
and `CACHE_PATH_BYTES` independently bound records and retained signed paths.
Under pressure, the node reclaims expired entries first, then prefers near-key
entries and later expirations. A valid PUT can continue to local delivery and
forwarding without being retained in the cache.

Each database worker processes one request at a time. Routing continues through
a database error and previous writes are not replayed. The service opens
PostgreSQL on first cache work; a database error retires the session and delays
reconnection until later cache work. Shutdown retires the database worker within
the native drain deadline; a worker still active at the deadline is reported as
unresolved.

## Underlay selection

The official defaults are `[dhtu-gnunet] ENABLED=YES` and `[dhtu-ip] ENABLED=NO`. The IP section accepts `NSE` (default4) and `UDP_PORT` (default6666, a16-bit
port); enabling both underlays shares the same DHT cache and request owner. Disabling both is a startup error. DHT local SERVICE `HOSTNAME`/`PORT` continue
to select the local client listener, independently of the IP underlay socket.

Use `[dht-rust] IP_BIND = 127.0.0.1` to select a specific numeric address.
An IPv6 link-local bind requires a local numeric zone, for example
`IP_BIND = fe80::1234%7`; other addresses do not use a zone. Omitting
`IP_BIND` uses the IP backend's wildcard binding. The setting requires an
enabled IP underlay. The original `[dht] DISABLE_TRY_CONNECT` gates new HELLO
candidate dialing through either backend. See
[direct IP routing](../../adapters/dht-std/API.md#direct-ip-composition-and-own-hello).

## Direct IP host

Interface snapshots retain native scope and prefix information. Windows excludes
tentative/duplicate addresses from local source candidates and disables ICMP
port-unreachable receive resets on the original UDP socket. Isolated datagram
errors do not retire the shared underlay or authenticate an earlier send.
