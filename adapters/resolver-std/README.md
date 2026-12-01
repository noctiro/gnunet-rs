# Official Resolver native host

This workspace adapter executes the GNUnet request4/response5
service over native TCP and Unix streams where available. It uses the borrowed
Resolver core, UDP DNSSTUB, DNS parser and explicit native IDNA backend.
Embedded hosts can select a system-policy DNS provider. Native callback code
is confined to that provider. The foreground
binary has explicit narrowly scoped activation capture and fresh-process daemon
separation; neither operation is hidden in the generic async host. The package introduces no protocol fields or official configuration keys.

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
files, numeric endpoints and an optional snapshots receiver. The caller owns
readiness and shutdown. A previously
requested stop skips binding. A stop during bound startup closes the original
listeners and cancels any pending readiness future.

For live DNS, pass the receiver from `startup::upstream_updates()` in
`EmbeddedDns::Datagram::updates`. A snapshot replaces the ordered upstream
list, retires the old DNS sockets and clears dynamic DNS cache entries. An
empty snapshot disables upstream queries. Existing lookups retain their
original deadlines and get fresh DNS transactions when upstreams are available.

`EmbeddedDns::System` uses DNS-SD on macOS, the DNS Client on Windows, and
the system name service on Linux and FreeBSD. The system owns DNS policy. The
adapter sends A, AAAA and PTR results over normal
RESOLVER IPC and omits IPv6 addresses that require a scope. Each question
admits up to 32 answers. System DNS requires an unprotected socket policy.
On macOS, intermediate DNS-SD records can end a batch but do not settle a
lookup before a requested record or a native negative answer arrives.
[Apple DNS-SD](https://developer.apple.com/documentation/dnssd/dnsservicequeryrecord(_:_:_:_:_:_:_:_:)) ·
[Windows DNS Client](https://learn.microsoft.com/en-us/windows/win32/api/windns/nf-windns-dnsqueryex) ·
[Linux getaddrinfo](https://man7.org/linux/man-pages/man3/getaddrinfo.3.html) ·
[FreeBSD getaddrinfo](https://man.freebsd.org/cgi/man.cgi?query=getaddrinfo&sektion=3)

Linux and FreeBSD run each blocking name-service query in a child under the
node's service identity. `SystemDns::for_worker` selects a trusted absolute executable.
That executable dispatches `SYSTEM_DNS_WORKER_ARGUMENT` to
`serve_system_dns_worker` before starting its runtime. `gnunet-node` supplies
this entry itself. Private pipes carry one bounded RESOLVER request and its
responses. The original parent-death signal covers process exit.

Timeout, IPC disconnect and shutdown request cancellation. Native admission
allows 16 concurrent Unix workers or 128 native operations on macOS and
Windows. The backend holds capacity until the original child is reaped or
the native callback owner retires. The host polls native queries on readiness.
If IPC output is blocked, completed replies wait within their original
lookup deadlines while other native queries can still finish.

Unix startup additionally supports activation. Windows uses the shared real
AF_UNIX transport and native endpoint ACL/cleanup owner. Standard Windows
foreground startup connects the private parent byte channel and console events.
Windows activation and detached startup use the shared native launcher and
retain listener and parent-control ownership across startup. See the
[standalone service](../../apps/gnunet-service-resolver/README.md#windows-process-startup)
and [native release qualification](../../spec/gnunet/external/RELEASE.md#native-and-sdk-qualification).

`serve_standalone` uses live system DNS on macOS and Windows and the UDP pipeline
with machine files elsewhere. The `foreground_listening_with_async_ready` and
`foreground_listening_with_clock` entries use the caller's explicit datagram
inputs. All three own the finished listeners and publish readiness after backend
construction and before drive. Publication failure follows the same explicit
host/listener cleanup and error retention path. Write submission and
parent-observed readiness are separate
[bootstrap facts](../service-startup/README.md#windows-parent-bootstrap).

## Ownership and cancellation

The caller owns two `Store` values and an IDNA workspace. Each store reserves
client and cancellation slots at construction. Lookups, ordinary effects,
cache and reply storage grow on demand within `Geometry`. Datagram mode also
grows a separate question pool, bounded by the number of queued starts and one
held lease. `Host` takes a `Resolver` and its matching scratch, borrows the IDNA
backend, and owns streams and the selected DNS source.
The native connection limit is a ceiling; socket state grows on admission.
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

`Host::set_runtime_clock` installs one RuntimeClock Arc and exclusive
subscription immediately after Host::new, before machine data/endpoints/admission/drive. All UTC cache/receive evaluation uses this original source; native epoch,
entropy functions and original scheduling deadlines are unchanged. Once data or
lookup work starts the source cannot be replaced. Logical changes are polled in
the drive waiter, alongside native I/O/timers. Clock errors and all other
post-construction failures still take the same Immediate physical shutdown;
subscription retirement and client/DNS cleanup require no new clock sample.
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
replacement and cancellation. `tools/verify.py` also runs the official C client
against the Rust UDP fixture and checks native localhost resolution and Unix
listener ownership in the standalone app. The SDK feature `official-resolver`
exports `gnunet::resolver_host`; builds without the host feature retain the pure
`resolver_service` core.
