# QUIC and HTTP/3 communicator host

This host owns the selected native Quinn endpoints, one standard communicator
MQ, one public PILS client, an optional NAT registration, and fixed
caller-supplied application loans.

`Runtime::new` requires a current Tokio runtime, explicit fixed TLS material,
active selectors sharing one RuntimeClock, finite Limits, and a matching Buffers
pool. It snapshots the selected live services together before admission. Queue
labels use the official numeric `quic-`/`http3-` address codec. Without NAT, the runtime
advertises only concrete, portable bound endpoints.

The raw profile retains stream0 without FIN/reset/STOP and continues accepting
stream4. The original 32-byte identity proposal and GNUnet frame cursors survive
canceled drive futures and partial provider writes. H3 uses its own concrete
HTTP3 link and pure slot loans, preserving the official application framing.
The shared [compatibility contract](../../spec/gnunet/compatibility.md) defines
peer interoperability qualification.

## Embedded foreground

`embedded::serve` owns the receive pool and runs the communicator on the
caller's Tokio reactor. With `embedded-config`, `Configured::read` and
`serve_configured` use the standard bind, TLS files and resource settings.
For explicit native listeners in standalone or embedded mode, set `BINDTO4`
and/or `BINDTO6` in `[communicator-quic-rust]` or `[communicator-http3-rust]`.
Each value is a comma-separated list of numeric socket addresses in that
family, such as `BINDTO4 = 127.0.0.1:2086, 127.0.0.1:2087`. Port zero lets
the kernel choose a port. The combined list accepts at most 32 listeners.
It rejects duplicates and wildcard overlap at the same fixed port. Every
explicit bind must succeed. These options conflict with `BINDTO` for the same
profile, and `DISABLE_V6` excludes `BINDTO6`. Rust callers can pass the same
selection through `Bindings::try_from_addresses`.
`DIALFROM4`, `DIALFROM6` and `DIALFROM6_LINK_LOCAL` select sources for IPv4,
portable IPv6 and link-local IPv6 dials respectively. Match the original
requested address, including `:0` for a kernel-assigned port. For example,
`DIALFROM6 = [::1]:0` and `DIALFROM6_LINK_LOCAL = [fe80::1%7]:2086` can select
different listeners. Rust callers use `Bindings::with_dial_source` for each
address class they want to select. Without a selection, the runtime uses the
only compatible listener or refuses an ambiguous dial. Accepted connections
use the listener that received them.
Use `read_with_environment` to provide an explicit filename context.
Both entry points take the original TRANSPORT, PILS and optional NAT selectors.
The caller supplies one shared clock through these selectors. Configured startup
applies its own NAT address limit and native IPC profile to the NAT selector.
`Settings.socket_policy`, or the explicit policy argument after `network_changes`
in `serve_configured`, prepares each original UDP socket before bind. Both raw
QUIC and HTTP/3 keep their sockets through identity replacement. Standalone
and low-level `Runtime::new` startup use the ordinary process policy.

Readiness gives the verified local peer and all bound UDP endpoints after
the original TRANSPORT registration is written. The `NetworkChanges` receiver
advances the original interface scanner. NAT retains address publication.
Complete the stop future and await retirement of the same runtime. The
`h3-profile` feature enables HTTP/3.

## Ownership and local facts

A queue id is checked, never reused within this allocation, and belongs only to
its original MQ. The source allocation is pointer plus checked caller Instance
allocation. An incoming frame has its exact private profile FrameId and one
original flow id. A matching Received callback is accepted only after the actual
Incoming frame completed its local MQ write. Closing the MQ classifies remaining
callback debts as lost; it cannot generate processing or FC acknowledgments.

The MQ validates the embedded frame before admitting a SEND. A queue owns one
SEND, with its original message id and deadline. Its body normally moves from
the receive allocation into the queue and then into the native link. Retained
storage includes the IPC prefix; unsuitable storage uses a compact body copy.
Native stream pressure leaves the SEND queued while later MQ commands, including
flow-control acknowledgments, can progress. Queued bytes have no native acceptance;
submitted bytes retain their known provider prefix and unknown-exposure facts.

Raw QUIC hands the admitted allocation to Quinn when its capacity is at most
twice the payload length. It keeps the unaccepted suffix across partial writes.
For a small body whose IPC backing exceeds that limit, Quinn copies only the
accepted bytes into its send window. HTTP/3 keeps the original body while
`h3-quinn` copies it into Quinn; the two profiles share MQ admission and receipts.

The local Sent result and additional queue credit use the same physical FIFO.
The output queue checks the full encoded length of each frame. Under
[backpressure](src/ipc/tests.rs), it keeps the original SEND and deadline until
the result can be queued once in order. Credit returns after both frames are written and
the exclusive SEND state is released. Credit describes this admission state, not
temporary HTTP stream availability. An H3 POST can still own its native/profile
row after its DATA was accepted and its local Sent result was written; that row
is reused only after its original response, body retirement and output
completion. Sent whole-write and provider plaintext acceptance do not prove UDP
transmission or remote HTTP/peer processing. Whole provider acceptance is never
automatically replayed as a new POST or stream message.

Native deadlines bound source lifetime, partial input, callbacks and sends
despite logical clock rollback. The first close fixes the shutdown grace.
Shutdown closes connections, releases the endpoint and drives the original
drivers until completion or expiry. The outcome distinguishes forced drop
from completion and preserves cleanup failures independently of the original
error. Loans return once their drivers, streams, callbacks and output retire.
An overdue connection with unsettled debt retires its whole source.

## Resource and runtime boundaries

The runtime drives one endpoint per bound socket and shares the configured
connection limit across the entire set. Quinn's pending Initials have a
separate budget: the greater of the connection limit and the listener count,
partitioned with at least one pending Initial per listener. These slots do not
admit application connections. A constructor reserves a driver slot before
Quinn delivers its future through the synchronous spawn handoff. Each socket's
drivers share its readiness latch and UDP write registration. Closing
deadlines can retire an idle driver without waiting for a wake. An original
slot remains held until its application row retires.

A handshake reserves application capacity only after completion, before
borrowing frame storage. The runtime schedules ready connections and tracks
output blocked on local IPC separately so an IPC wake need not poll idle
connections. Driver, callback and loan identities survive table compaction.

Caller pools cap retained connections and bodies. Raw receive slabs default to
1232 bytes with an advertised outbound queue MTU of 1000. HTTP/3 receive bodies
default to 1452 bytes with an outbound MTU of 1080 and at least `H3_POLLS + 2`
slots per connection. The configured foreground reserves Raw slots at startup
and allocates each slab after its first valid frame header. HTTP/3 checks the
body limit at headers and reserves body storage on the first nonempty DATA.
Raw reads use the receive slab directly; a held frame pauses that connection's
reads. `FRAME_POOL_BYTES` caps all receive bodies at full capacity and their
slot and loan metadata.
Backend QUIC windows, pending initial bytes, stream credit, output frames and
bytes, receive slices and source lifetime have separate bounds.
Quinn uses the original UDP socket with Tokio readiness. Recoverable send
failures count as datagram loss; only accepted bytes contribute to the send
total. Isolated receive errors such as Windows ICMP TTL expiry keep the
endpoint alive; terminal errors preserve their native cause.

Quinn runs TLS 1.3 through explicit Rustls configurations, with profile-specific
ALPN and early data, resumption and tickets disabled. The
[shared Rust provider](../rustls-provider/README.md) handles handshake and packet
protection and checks CertificateVerify signatures. The adapter supplies Rust
Retry integrity, stateless reset and address-validation token keys. Configured
credentials use the shared provider's private-key validation and signing.
GNUnet peer authentication remains the responsibility of the transport protocol.

## Native NAT

Portable bound UDP addresses, including wildcards, are registered in one NAT
request through the native sockaddr ABI, in bind selection order with their
actual ports. A scoped-only configuration does not use the NAT selector. The
application profile supplies the NAT section, address prefix, queue MTU and
TLS ALPN. IPv6 listeners use
`IPV6_V6ONLY` on all hosts.
A standard numeric `BINDTO` port binds separate IPv4 and IPv6 wildcards. The
runtime skips a family only when the OS cannot create its socket. Permission,
socket protection and bind failures are startup errors. A zero port lets the
kernel assign each port. `DISABLE_V6` selects the IPv4 wildcard; a literal
address selects its own family. Use the explicit Rust keys to require specific
addresses in one or both families.

An IPv6 link-local bind must include its local interface index, for example
`BINDTO6 = [fe80::1%7]:2086`. The index authorizes link-local peers on that
socket, including an unscoped numeric CREATE destination. A conflicting
native zone is rejected. A wildcard does not authorize a zone: Quinn's
UDP interface cannot carry the local packet interface through the connection
and back to the sender. Peer destinations must be concrete native unicast
with a nonzero port. Portable dial sources do not apply to link-local peers.
A link-local CREATE uses the configured scoped dial source or the sole
scoped listener. An ambiguous dial fails before allocating a connection.
A native destination with a zone can only use listeners for that link. The
numeric wire address carries no local zone or source port. Every accepted
connection keeps its original listener and checked peer address through
retirement. Multiple incoming
QUIC connection IDs may share that route.

Queue labels and HTTP/3 authority omit the interface index, as in C. The native
listener retains it for local routes. Scoped listeners stay outside NAT
registration, TRANSPORT address publication and HELLO. A NAT callback can
advertise a concrete portable endpoint in a registered native family, including
a mapping whose port differs from the local bind.
NAT add/remove callbacks retain their original AddressId. Publishable addresses
receive a standard TRANSPORT address id. A withdrawal waits for room in the
TRANSPORT queue and removes that same id before later address changes are processed.
If the NAT connection drops, the communicator withdraws all addresses from that
registration, backs off, then replays the original portable binding list.
The UDP sockets, existing QUIC connections and TRANSPORT session stay open.
A replacement registration receives new address IDs. Clock, configuration and
protocol faults remain terminal. The pinned raw C communicator has no reversal
implementation and no STUN handler; reversal notifications report that limit.

One read-only interface capture per communicator runs outside the event loop.
The last fresh snapshot supplies LAN/WAN categories for both address families;
loopback classification needs no snapshot. Route hints invalidate the previous
snapshot and coalesce while a capture runs. Before a successful capture, after
expiry, or after capture failure, new non-loopback observations use the
unspecified category. The caller can configure the refresh interval (120 seconds
by default). Closing discards any pending result without waiting for native
enumeration. Existing queues keep their original attributes.

## Runtime composition

The `program` feature connects the shared standard PROGRAM to this runtime,
configuration, selected logging, signals, Resolver and caller-owned receive
pools. The `gnunet-communicator-quic` and `gnunet-communicator-http3` binaries use
that entry point. Configured TLS pairs are loaded with finite byte and chain
limits. The standalone HTTP/3 program selects the official working directory
defaults for omitted paths. Embedded communicators require both paths or use an
in-memory pair. HTTP/3 recovers a missing configured file by publishing a fresh
matching PEM pair; raw QUIC creates a pair only if both files are absent and
preserves a partial pair. Native private file permissions apply to generated
credentials. Original parent-directory and file handles authorize publication
and cleanup. File flushes and directory barrier observations stay separate.
[Native directory barrier](../native-std/API.md#anchored-filesystem-operations)

Linux, macOS, FreeBSD and Windows share the same runtime. Native client startup
captures original inheritance once and refuses service listeners. Unix applies
configured process privileges; Windows verifies the configured primary-token
SID. Shared native stop subscriptions retain the original parent control.
Identity selection and the first stop check precede TLS credential and UDP
endpoint creation. On Windows, the endpoint sets `SO_EXCLUSIVEADDRUSE` before
binding and gives the same socket to Quinn.
Standard-stream and credential-file calls retain native OS blocking semantics.

## Building

```sh
cargo build --release -p gnunet-communicator-quic -p gnunet-communicator-http3
```

## TRANSPORT source recovery

When only the local TRANSPORT MQ fails, CLIENT replaces it while QUIC endpoints,
native connections, PILS and NAT remain live. Old IPC prefixes, callbacks and
results retire with their MQ. A submitted stream send continues with its original
ID, deadline and known exposure; the replacement queue advertises zero credit
until it settles. The old SENT result and flow ACKs never move to the new MQ.
Never-submitted output is erased. Protocol, clock, provider and permanent
resource failures remain terminal.

The replacement writes REGISTER and announces current addresses and live queues
under fresh local IDs. Recovery requires complete writes of those announcements
within the active bound, even while unrelated traffic is queued. Address
announcements use their remaining original validity. Initial startup expiry
applies until the first Ready; operation and runtime deadlines survive replacement.

Both normal QUIC and HTTP/3 programs select the PILS identity/HELLO profile from
`[PILS] PROFILE`: `reference029` (also `reference-0.29.1`) is the
default; `deterministic` (also `reference-deterministic`) selects the official
conditional address-derived profile. Explicit `lsd0014-text` selects the
published textual derivation. Optional `[communicator-quic-rust] PILS_PROFILE`
or `[communicator-http3-rust] PILS_PROFILE` must agree with an explicit global
choice. This selection is independent of the TLS/ALPN application profile.

Each connection fixes its local identity before handshake. When the verified
identity changes or PILS disconnects, retire the TRANSPORT MQ and all old
connection drivers and loans before admitting work again. The process keeps
its endpoints, TLS configuration, NAT claims, frame pool and serial counters.
After PILS connection loss, admission requires a signed, unexpired observation
from a newer epoch of the original client and a newer identity revision.
Repeated changes or losses share one recovery window of at most 30 seconds on
both clocks until REGISTER and address writes complete. A failed recovery
preserves the first connection failure alongside the terminal cause.

## Statistics publication

The applications publish `# peers active` under `communicator-quic` and
`# connections active` under `communicator-http3` through the
[shared producer](../statistics-std/README.md#service-statistics-producers).
The pinned C sources name these gauges but leave their publisher unset.
Rust counts owned connection rows, including rows still retiring; this does
not establish authentication or delivery. Once shutdown releases those rows,
the final snapshot reports zero.
