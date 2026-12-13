# Shared CLIENT host adapter

This adapter owns Unix/TCP endpoint selection, caller-shared live configuration,
retained connection attempts, bounded address probes and explicit Resolver ports. It adds no service protocol and never constructs a broker, a STATISTICS owner,
a native-DNS fallback or a background task. The caller drives one shared process
Resolver and supplies its typed resolution context and canonical clock.

`EndpointSource` samples configuration at logical MQ creation. `Endpoint` keeps
that MQ selection; `ConnectionAttempt` retains the original socket/DNS/timer work
across canceled wait futures. Connected bytes use runtime `Connection`, whose
optional generic lease drops before the exact original socket. The broker's
lookup drain implements that lower-level lease. PortError preserves the original
resolution/time cause and terminal attempts retain it on repeated polls.

`AddressLookup::poll_endpoint` selects the service port on the original
`SocketAddr`. CLIENT and HTTP pass its IPv6 scope and flow information through
to the native TCP socket. An IP-only Resolver supplies an unscoped address;
a source of scoped addresses must reject an IP-only observation it cannot represent.

`channel::Channel` retains the current attempt, retry timer, clock subscription
and `Framed` socket across canceled waits. Detaching drops the current physical
connection but permits another attempt. Closing also releases the subscription
and prevents recovery. The domain owns acknowledgement credits, peer epochs,
request cancellation and the decision to retry after a protocol loss. Socket
readiness never reports transferred bytes or application success. `official-client` exposes
this layer in the SDK; `official-statistics` additionally enables the STATISTICS host.

By default a scheduled retry starts its timer on the next connection poll.
`reserve_retry_timer` starts it immediately, without hiding the failure that
selected the delay. `detach` drops the timer but keeps the delay;
`detach_preserving_retry` keeps the original timer across suspension. `close`
discards both and prevents another attempt.

## Live service configuration

`Endpoint::configuration_live(config, section, resolution)` reads the service
configuration when a logical connection is created. It caches `HOSTNAME` and
`PORT` for that connection. Each attempt that tries local IPC reads the current
`UNIXPATH` when the attempt starts: on even rounds, or every round if no TCP
endpoint was configured. A new logical connection reads all three settings again.
Each selection reads one immutable revision of the supplied configuration,
including its current `[PATHS]`, and retains only the selected endpoint values.
`LiveConfiguration::snapshot` separately provides an owned configuration copy.

`LiveConfiguration::replace` swaps the configuration without waking a client,
restarting an attempt or moving an established stream. The separate
`SharedResolution` argument comes from the caller's
[Resolver broker](../resolver-broker-std/README.md#configuration-and-lifetime).
Replacing the service configuration does not select a different Resolver.

## Native endpoints

Windows `UNIXPATH` attempts use the runtime's AF_UNIX stream adapter, with the
same attempt guard, cancellation owner and official path-shortening rule. Socket
names require valid UTF-8 and native sun_path bounds; general Windows WTF-8
filenames are not silently substituted. Connecting grants no peer identity or
application acknowledgement. See the [local stream contract](../service-runtime/README.md#local-streams)
for ownership and remaining Windows listener/credential qualification.

## Service presence

`presence::test` follows the pinned official weak synchronous observation on
Unix and Windows. ARM-managed `UNIXPATH` uses existence without connecting;
Windows queries native reparse-node attributes. Other existing local endpoints
are connected and immediately closed. Refusal/missing nodes fall through to the
configured TCP test. Loopback TCP uses bind evidence; other configured hostnames
are assumed up without DNS or a connection. No result authenticates a service,
proves application readiness or acknowledges a request. This synchronous probe
has the same potential to block during connect as its official counterpart.
