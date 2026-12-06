# Official Resolver native host

This workspace adapter executes the GNUnet request4/response5
service over native TCP and Unix streams where available. It uses the borrowed
Resolver core, UDP DNSSTUB, DNS parser and explicit native IDNA backend.
The optional `system-dns` feature connects the same service engine to the
[operating-system resolver](../system-dns-std/README.md).

[`gnunet-service-resolver`](../../apps/gnunet-service-resolver/README.md) is the
standalone application. `examples/fixture.rs` drives the same host with supplied
machine files and a loopback DNS server for interoperability checks.

## Platforms and entry points

`startup::foreground_configured` runs the same bounded service engine on Linux,
macOS, Windows and FreeBSD with configured local and TCP listeners.
`foreground_tcp` explicitly selects TCP alone. Both accept `MachineInputs`
and DNS endpoints, a readiness callback and the caller's shutdown future. Windows
validates configured process identity with native token/account SIDs; Unix uses
native UID/GID observations. TCP admission always uses address ACLs, never a
substituted local process identity.

Applications can poll `startup::serve_embedded` on their own Tokio runtime.
`EmbeddedSettings` supplies explicit configuration, one `EmbeddedDns` source
and the application's shared `RuntimeClock`. Datagram inputs carry machine
files, numeric endpoints, a snapshots receiver and the UDP socket policy.
The caller owns readiness and shutdown. A previously requested stop skips
binding. A stop during bound startup closes the original listeners and cancels
any pending readiness future.

For live DNS, pass the receiver from `startup::upstream_updates()` in
`EmbeddedDns::Datagram::updates`. A snapshot replaces the ordered upstream
list, retires the old DNS sockets and clears dynamic DNS cache entries. An
empty snapshot disables upstream queries. Existing lookups retain their
original deadlines and get fresh DNS transactions when upstreams are available.
An embedding can obtain `UpstreamChanges::snapshot_reader()` before passing
the receiver to Resolver. It shares the registered startup endpoints in actual
DNSSTUB order, then the latest live snapshot, including an explicit empty list.

With `system-dns`, `EmbeddedDns::System` delegates queries and search policy
to the [native backend](../system-dns-std/README.md). Applications that require
control of each upstream socket use the datagram variant. The host assigns
lookup generations and deadlines, cancels on timeout, IPC disconnect or
shutdown, and retains completed replies during IPC backpressure. Datagram-only
builds omit the native query owner and worker.

Unix startup additionally supports activation. Windows uses the shared real
AF_UNIX transport and native endpoint ACL/cleanup owner. Standard Windows
foreground startup connects the private parent byte channel and console events.
Windows activation and detached startup use the shared native launcher and
retain listener and parent-control ownership across startup. See the
[standalone service](../../apps/gnunet-service-resolver/README.md#windows-process-startup)
and [native release qualification](../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification).

`serve_standalone` uses live system DNS on macOS and Windows and the UDP pipeline
with machine files elsewhere. `serve_datagram` takes explicit `DatagramInputs`,
including socket policy and optional upstream updates. Both take ownership of
finished listeners through `ListeningSettings` and await readiness publication
after backend construction. Publication failures retain host and listener
cleanup errors. Write submission and
parent-observed readiness are separate
[bootstrap facts](../service-startup/README.md#windows-parent-bootstrap).

## Ownership and cancellation

The caller owns two `Store` values and an IDNA workspace. Each store reserves
client and cancellation slots at construction. Lookups, ordinary effects,
cache and reply storage grow on demand within `Geometry`. Datagram mode also
grows a separate question pool, bounded by the number of queued starts and one
held lease. `Host` takes a `Resolver` and its matching scratch, borrows the IDNA
backend, and owns streams and the selected DNS source.
The session table fixes frame, write and connection limits for its lifetime;
socket state grows on admission. Packet parser limits apply to the datagram backend.
Clients with no I/O are parked until socket readiness or newly queued output.
Optional idle expiry uses the earliest deadline and renews only after bytes
move on the stream.
Each stream allocates receive storage after validating a frame header. Its
send queue grows on demand and holds at most `Limits::max_pending_bytes` unsent
bytes, including partial frames. The host leases a response only when its
destination has room for a complete supported frame. It copies the response
into the stream queue in wire order before releasing its `EffectTicket`.
Blocked replies stay queued in the core while other clients and backend
cancellations can proceed. Native system results wait for enough shared
effect slots to publish their answers and END together. A timeout can enqueue
its END while an unrelated reply is blocked if an ordinary slot is free. An
expired native system operation releases its resources even when its END must
wait for a slot. EOF retires only the departing client's requests and effects,
leaving the cache available to other clients. Core admission capacity closes
only the responsible physical client.

`Host::admit` consumes a shared runtime `AcceptedConnection` for embedding with
caller-owned acceptance. It uses the same ACL, Unix credential, capacity and
native diagnostic path as `drive`; rejected connections close at that boundary.

StartQuery calls stub admission and explicitly detaches Admission.evicted
from the old lookup. If adoption fails, the newly admitted token is
canceled before reporting unavailability/releasing the lease. Normal send errors
leave the stub's original retry active. StartQuery compares its original deadline
before minting a token: a start delayed past 30 seconds is retired by the core
without sending an expired query. Existing due timers also run before a held
DNS datagram is processed.

A DNS callback moves the original receive buffer and request token into one
pending slot along with its callback UTC. No second packet buffer is needed.
Send and socket events can settle while IPC replies are blocked. A retained
datagram waits for queued IPC replies to advance before processing; until then,
the host does not poll for another stub event.
Resource refusal retains that exact datagram and returns an observable error
with the original core state intact. Another receive cannot overwrite it. A
permanent pool or metadata limit remains an explicit repeatable error. Its TTL
UTC is fixed across capacity retry; cache evaluation uses current UTC. A
callback with unavailable UTC is rejected and discarded without changing the
original lookup deadline; a later fresh response can recover.
A complete IPC frame survives a clock error during dispatch and is retried
on the next drive without reading the request again.
Cleanup that exceeds one work budget yields and continues before another UDP
poll. Decoding borrows the held datagram and uses scratch only for expanded
fields. The expanded size limit still counts borrowed data. The datagram
backend reuses one DNS-sized text workspace and a separate wire name arena.
Cached names are copied directly from the text workspace into the pool.
Every name is projected through the native backend; URI targets remain bytes.
No additional QR, rcode, question, traffic-class or fixed A/AAAA-width filter
is added.

RX/TX offsets, queued frames, associations, the pending datagram and original
monotonic deadlines are Host fields. Canceling a drive future drops only wait
futures, without replaying submitted frames or resetting timers. DropClient first
drops its stream and TX queue, then releases the close lease. Stop closes
all client streams and retires the selected DNS backend before releasing Stop.
The caller owns
listeners; the foreground assembly closes BoundListeners after stopping the
host. Failed endpoint cleanup retains the original owner in
`startup::ForegroundFailure::listener_cleanup`, alongside independent drive and
host cleanup failures. Callers can downcast the returned error and retry the
remaining owner's `close`. Cancellation and Drop cleanup remain best effort.
Inherited Unix paths keep parent ownership.

## Native startup and explicit resource scope

`MachineInputs::production` samples startup inputs for the optional datagram
backend. Unix reads literal
`/etc/hosts` and `/etc/resolv.conf`; Windows reads hosts from the native configured
Internet database directory (`DatabasePath`) and queries operational adapters'
DNS servers. Only an absent registry path selects the system directory's
`drivers/etc`; discovery failures stay distinct from hosts-file read failures. Native server tuples retain their ports, IPv6 scopes and first-attempt
order. File reads have a caller-selected byte ceiling (16 MiB in the Unix binary)
and grow backing geometrically within that ceiling. `MachineDiagnostic` retains
the actual source and read/query/resource error, with that failed input empty.
The datagram source reads these files without modifying them.
Windows obtains the primary DNS domain separately; an empty primary domain uses
the first nonempty operational-adapter suffix. Domain errors have a distinct
`MachineSource::DnsDomain` diagnostic and leave valid server inputs available.
`MachineInputs::search_domain` installs this single domain after literal file
loading. Neither explicit embedding inputs nor the system DNS backend triggers
datagram input discovery.

`Host::set_search_domain` uses the pure core's existing GNUnet expansion rule:
original cache first, append the configured domain only to a name without dots,
then preserve the original lookup, family sequence, stub token and deadline.
C-string prefix and source name bounds remain unchanged. None clears an explicitly
installed domain; `MachineInputs::search_domain = None` instead leaves the file's
domain unchanged. Changes after client admission or with pending effects are
refused, preventing a new domain from relabeling live queries or cached results.
Windows search-list, devolution and NRPT policies are outside this single-domain
profile.
Parsed Unix nameserver addresses use port 53. Invalid IP syntax is
counted; server-array exhaustion is an explicit error. Missing upstreams keep the
original 30-second service timer, without early END.

Configuration, ACLs, listener binding and activation use the shared native
service runtime with section `resolver`. Default shutdown is Immediate, matching
GNUNET_SERVICE_OPTION_NONE. Soft exists only as an explicitly selected library
operation and waits for connected clients rather than lookup count. The binary
uses standard SERVICE options and explicit daemon readiness. Unix startup retains
activation and prebound TCP before applying `USERNAME`, then finishes local
listeners and initializes DNS as that account. Unix admission uses shared kernel
UID-first/GID-or-group checks; absent flags are false. Generic async embedding
verifies a configured account against real/effective IDs without changing them.

`Host::new` creates matching live and staging state from `HostStorage` and
installs the IPC policy and UTC source from `HostSettings` before admitting work.
`Ports::with_clock` owns one change subscription for the host; logical changes
share the drive waiter with native I/O. Scheduling deadlines keep their original
monotonic origin. A failed subscription or initial sample closes the host, and
cleanup requires no new clock sample.
Original construction, drive or readiness errors and independent host/node
cleanup failures are retained together; an actual
physical report is present only after host construction. The foreground
embedding uses native UTC and requires an already prepared identity. The
RESOLVER service and client broker use the target SDK's native address-family
values for local IPC.

Default logical geometry is clients64/lookups128/hosts1024/buckets1025/records4096/
effects512, with two independent 8 MiB aggregate byte pools. Legal record width
is 65,535 bytes, independently of aggregate capacity. Host TX is 256 KiB per
connection. Datagram limits allow 65,535 wire bytes, 4 MiB of expanded data,
13,104 queries and 5,956 records per packet. The parser allocates on demand,
reuses an arena up to the wire limit, and releases larger temporary arenas
after parsing. Allocation overhead and kernel buffers are outside these
limits. Diagnostic counters saturate at `u64::MAX` and cannot abort or replay
a business commit.

## Development

`cargo test -p gnunet-resolver-host` covers IPC, explicit UDP inputs, upstream
replacement and cancellation. Add `--features system-dns` for native-query
scheduling. `tools/verify.py` also runs the official C client
against the Rust UDP fixture and checks native localhost resolution and Unix
listener ownership in the standalone app. The SDK feature `official-resolver`
exports `gnunet::resolver_host`; builds without the host feature retain the pure
`resolver_service` core.
