# GNS service host API

This package supplies the current pure-resolver manager, native dependency
providers, ordinary DNS/system/files-profile composition and official type500/501
IPC Server. `gnunet-service-gns` provides the standard SERVICE process lifecycle. Full security is supplied by the separately implemented validating DNS factory;
there is no successful dummy provider or client-as-server substitution. These
source components do not claim runtime or mixed-node acceptance.

`Manager` owns `gnunet_gns::Resolver` and host metadata indexed by the original
query's slot. The result and slot stay with the resolver until the caller takes
the result. Started and retiring provider operations occupy separate bounded
storage, with at most one per query. The manager reclaims sparse host storage
when there is no immediate work. Preparation and native operations are queued
when they can make progress. Providers wake the original operation when its
guard, value or retirement can progress. A wake processed before the canonical
clock is available remains queued for value delivery. Ports use the core's
`EffectKind` values.

Every request has one finite source-clock target and one original native target. All nested effects and any read reconnect inherit those exact bounds. Callers
poll `poll_native_guard` before sampling their shared clock and pass that sample
to `poll`. The manager indexes native and canonical deadlines independently.
One native alarm tracks the earliest unfinished query even when the source clock
is unavailable or has rolled back. `poll_close` and explicit cancellation need
no source time and do not admit new ordinary work.
The installed SERVICE retains one shared clock and broker.

A native failure is consumed for only its original `EffectId`. Shared-source
failure/recovery is a separate owned observation and cannot clear unrelated
queries or declare an old mutation complete. Provider read reconnect belongs to
the same original operation; potentially exposed NAMECACHE insertion cannot be
replayed. Invalid DHT candidates remain on the same original GET until a valid
candidate, exhaustion, budget exhaustion or cancellation. Authenticating the
original encrypted GNS block remains the existing resolver's responsibility.

Successful local admission/write is not a revocation answer, cache reply,
NAMECACHE store ACK or DHT result. Receipt kinds are checked against the original
effect. The host transfers owned DNS and system records to the resolver, which
validates their count, byte size and retained capacity. A late callback is
retained as a distinct observation and cannot finish an already expired lookup.

Cancellation does not Drop an operation and call it complete. The operation is
fenced once and retained while its real `poll_close` runs. A distinct cleanup
error does not imply `Closed`; the provider's terminal report is returned
in `Event::Retired`. A new effect for that query is admitted only after the old
operation actually retired. Results may be consumed only after that original
operation is gone, while unrelated requests continue fairly. The caller must
preserve owned failure and retirement events even if the final lookup succeeds
(for example when optional cache insertion fails). A returned business result
still needs reply encoding/whole write on its original client connection.

Source review and later static compilation are not
runtime recovery or mixed-node interoperability acceptance.

## Dependency providers

`dependencies::Backend` adds the standard NAMECACHE, REVOCATION and DHT
clients. It requires an auxiliary `Provider` for DNS, system resolution and
symbolic service mappings.

NAMECACHE uses one multiplexed native client and bounded per-operation mailboxes,
with genuine opaque operation/RID/epoch mapping. Each encrypted response is moved
from the client without a second ciphertext copy, then the existing GNS
resolver authenticates/decrypts it for its authoritative zone and label. Only the
CACHE response supplies a status. Foreground stores and background refreshes
pass the authenticated DHT ciphertext and its signature proof to the
NAMECACHE client. The client charges the retained capacity and may compact
oversized backing storage.
Partial cancellation drains the original
suffix under the client's existing fixed retirement bound. Full-write loss is
Unknown, never a replay instruction. Shared source loss keeps its owned
cause, while each affected operation supplies its own local terminal result.

REVOCATION follows the existing one-request-per-MQ native API because its wire
response has no request ID. Only a query word 0/1 yields revoked/valid;
unknown words fail. Original MQ close, exposure and transient connection failures
remain separate from the raw service response.

DHT uses one native client with original `GetId`/epoch mappings and one shared
receive mailbox. The original GET must consume or relinquish its candidate before
another frame is read. The mailbox reuses the received allocation when its
capacity fits the candidate budget; otherwise only the ciphertext is copied.
It requests official GNS_NAMERECORD block type 11,
DEMULTIPLEX_EVERYWHERE and replication 10 with an empty extended query, as in
pinned v0.29.1 `gnunet-service-gns_resolver.c` (`DHT_GNS_REPLICATION_LEVEL` and
`GNUNET_DHT_get_start`). This client observation grants no block authentication. Bad candidates remain the pure resolver's decision. The original GET is reused
by the client's safe read reconnect, with its original whole-query bounds.

GET cleanup waits for whole STOP writing, removal before issue, or actual
old-MQ retirement. A stuck STOP is fenced by the same original native hard and a
native sleep even when canonical time fails. Retiring that old MQ lets the
same client safely restore only other still-live readonly intents. A canceled
GET is not reconstructed. The administrative whole-provider close is retained
as physical metadata rather than emitted as a fictitious backend failure.

Shared clients connect only when work exists. Request tables grow with admitted
operations up to the configured cap, independently of frame and candidate
budgets. Callbacks resolve to their original operation, and shared polls use the
earliest indexed deadline. Each operation keeps its original native bound.

The DHT native adapter receives only a minimal observation-deadline seam: after
its canonical clock work it rechecks the same optional wait deadline before
starting the next native step. That observation is still not GET completion.

## Ordinary auxiliary dependencies

`auxiliary::Auxiliary` composes DNS-only recursion, shared Resolver forward
subscriptions, and a protocol and service registry. The standard GNS service
uses this auxiliary as part of `dependencies::Backend` under its existing
manager, clock, and Resolver broker.

System redirection uses the original foreground `Context::ip_get`/`Query` and
actual `Delivery` callbacks. Only `Completion::End` returns a complete record set;
partial lists, source loss, timeout and malformed replies remain failures. The
address API supplies no DNS TTL, so its explicit configured data lifetime is a
policy value. Actual addresses keep `Origin::System`. Clock-free cancellation
revokes only the original subscription's receipt; its report explicitly leaves
any shared wire/tombstone/partial IO with the same foreground Driver. The service
must actually disconnect that Driver before reporting whole-service closure.

The default BOX/SBOX registry checks the operating system's protocol and service
databases first, then the corresponding GNS GANA assignments. A decimal port
within `1..=65535` is the last service fallback. A confirmed miss keeps the
literal SBOX selector. A resolved `BoxSelector` carries both a nonzero protocol
number and a nonzero port. Only candidate BOX records need a registry query.
Other native query errors propagate. If the platform uses musl, protocol lookup
matches its fixed built-in table and the system service lookup accepts lowercase
`tcp` and `udp`.

One service-owned thread performs native lookups, with up to 32 queued requests.
Cancellation and the original hard deadline stop queued requests before they enter
the next native call. An entered call stays owned by its worker until it returns.
The service confirms worker exit by joining it during shutdown.

An explicit `PROTOCOLS_FILE` or `SERVICES_FILE` selects the prepared file registry.
The unset counterpart comes from the system directory. Windows uses `protocol`
and `services` under `DatabasePath`. The file profile checks byte and row bounds
during preparation and uses the same fallback order. A complete GANA mapping
remains usable when file preparation fails. Other requests retain the preparation
error.

GNS2DNS nameserver hostnames go through the shared Resolver by default;
`NameserverLookup::WireDns` selects the explicit numeric bootstrap source.
Raw DNS and DNSSEC use a numeric bootstrap snapshot per operation when needed
and never route through GNS. The `DnsQuestion` retains the original GNS2DNS
namespace before unresolved labels are prepended. It binds referral and trust
anchor scope. Server retries and the secured provider share the same immutable
question and trust records. DNS replies are
matched to the source, original wire ID/opcode and complete IN question,
using DNS ASCII case-insensitive name comparison. A TC prefix triggers TCP without
requiring its intentionally truncated RR body to parse. UDP and TCP share the
same already-fixed exchange and whole-query boundaries. TCP prefixes/bodies retain
partial byte counts; expiry never becomes a successful empty answer.

Referrals, glue and addresses discovered within a DNS exchange use only wire DNS. CNAME
chains already present in a complete answer can produce their target RRset
without an unnecessary second lookup; alias expiration bounds the result. Names,
record counts, DNS bytes, rejected packets, depth and total exchanges are bounded.
Concurrent queries share a datagram buffer that is allocated on first readable
UDP input. It holds one extra byte to detect oversized replies and is returned
after decoding or before TCP fallback. Decoding borrows wire payloads until
conversion to owned records. Compressed fields use stack space first; larger
expansions allocate up to the configured arena cap and retry within the original
deadline. The decoder reads the EDNS response code in the same pass and keeps
OPT separate from GNS records. TXT becomes GNS octets, including embedded NULs.
The host transfers owned DNS and system replies to the resolver. The resolver
checks input limits and provenance, removes expired records and reuses buffers
whose retained capacity fits the result limits.

Recoverable DNS errors retain one owned original cause and an omitted
count, while the last terminal cause is returned separately. Native socket byte
counts and callback/operation closure are independent of DNSSEC authentication. `failed_counted` and `NativeFailure::spent` charge already performed recursive work
even when a DNS/TCP attempt fails; fallback cannot silently recover that original
query budget. This does not add tickets, wire fields or retry deadlines.

Security-required GNS2DNS remains an explicit capability boundary. A real
`Secure` provider can be installed with the same clock and original owned request,
authority/security records and bounds. No fake validator is provided. Without one,
nonempty authenticated security records fail as `SecurityUnavailable` before native
DNS work instead of silently trusting AD or downgrading the request. The standard
SERVICE installs `with_dnssec`, which accepts authenticated DS and DNSKEY
anchors. A matching DNSKEY must verify a signature on the complete apex
DNSKEY RRset before any key in that set can validate responses or bounded denial
proofs. The Rust
verifier supports RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA/P-256,
ECDSA/P-384 and Ed25519. RSA accepts 1024- to 8192-bit moduli and checks the
complete PKCS#1 v1.5 encoding. Ed25519 rejects noncanonical encodings and
small-order points. DS supports SHA-1, SHA-256 and SHA-384. NSEC3 uses bounded
SHA-1. See the [upstream GNS2DNS limit](../../IMPLEMENTATION_STATUS.md#namestore-and-gns)
for co-located security records.

Standalone DNS QTYPE=RRSIG remains explicitly `Unsupported` in this
required-security interface. [RFC 4035 section 2.2](https://www.rfc-editor.org/rfc/rfc4035.html#section-2.2)
excludes RRSIG records from RRset signing;
[RFC 8482 section 7](https://www.rfc-editor.org/rfc/rfc8482.html#section-7)
leaves standalone RRSIG-query handling unspecified. This is a deliberate query
policy, distinct from verifying the signatures accompanying ordinary requested
RRsets. An isolated signature response is never presented as an authenticated
RRset, and this policy does not block those accompanying signatures. No later
work-in-progress draft is treated as an established standard.

The candidate
author ran no compiler, query, parser/model/test, cryptography, key generation,
resolver, socket, storage or worker. Central static checks remain separate from
runtime restart/recovery and mixed-node acceptance.

## Official IPC frontend and SERVICE owner

`server::Server` retains canonical type500/501 client framing around the
same Manager. Each original peer and call has an opaque local identity separate
from WireId. It preserves partial output prefixes, immutable suffixes,
bounded frame credits and original input/request/native bounds. A query result
is taken only after its original native task retired; a queued result is distinct
from whole local write. Bad input/client loss cancels only that peer's
original calls. Soft stop gates new input and finishes previously admitted
results, while Immediate physically retires peers and drives native cleanup.

Each connection is polled on native readiness or when it gains local work.
An input frame that cannot be admitted retains its original deadline while it
waits for credit. Query completion identifies its original call directly, and
a prepared reply blocked by its connection's output budget is retried when a
frame on that connection finishes. Records are encoded directly into the
immutable wire frame, which keeps the call slot until its last byte is written
or the stream retires. The native guard indexes partial input, prepared replies
and queued output, including a reply behind a partially written head.

`dependencies::diagnostics` consumes owned causes/reports into static diagnostics. It
erases only borrowed token authority into diagnostic serials; no static token,
completion or cancellation authority is reconstructed. Whole service completion
still requires the frontend's local Stopped plus separate original shared
Resolver Driver retirement in `gnunet-service-gns`.

The standard SERVICE app supplies prebind/USERNAME/Unix access ordering, daemon
ChildReady after local preparation and stdout flush, the single process
SharedClock/broker, bounded source recovery, dependency construction,
selected Reporter and unconditional original-owner cleanup. It consumes the
separately implemented validating DNS factory rather than a placeholder security
success. Source construction/static checks do not constitute runtime acceptance.

## Expiry checkpoint

`Manager::new_with_expiry_checkpoint` restores the resolver's exact signed
content witnesses before admitting a query. Updates share a bounded table and
one [snapshot worker](../snapshot-std/README.md). A direct path has an existing,
durable parent. `Manager::new_with_managed_expiry_checkpoint` prepares a managed
path below a configured root. If the root's parent qualifies as a service
namespace, the manager can create the root and synchronize its name on every
open. Otherwise the root must already be provisioned. Either form refuses
startup if a required native naming barrier cannot be established.
The worker batches observations and
checks the original write receipt before releasing dependent results or starting
dependent cache inserts. Unrelated queries proceed while writes are pending.
Checkpoint waits keep the original deadlines and are cancellable. Witnesses
used by a query stay in the table until the manager hands off the result or
discards it. A collision with a protected witness fails the affected operation.
An optional refresh refuses a selected frame if its required witness was
evicted before the cache write starts.

A write failure reports its original cause in `ExpiryCheckpointFailed` and
stops further commits. Work that needs an uncommitted witness fails with
`Storage`. The official GNS IPC reply has no failure field and encodes this
as zero records; DNS interception reports `SERVFAIL`. Orderly shutdown drains
any final cut and joins the worker. This protects retained evidence across
process restart. Power loss recovery depends on the filesystem and directory
sync support; an accepted native barrier is not a guarantee about device caches.
The checkpoint shares no files with NAMECACHE or the publisher nonce ledger.

## Background cache refresh

`Manager::new_with_refresh` enables background refresh of cache entries near
expiry. One pending hint feeds a bounded table (8 jobs by default, up to 64),
deduplicated by query key through retirement. Each refresh has its own identity.
`RefreshProvider` admits only a borrowed DHT key or signed NAMECACHE frame and
returns a separate operation type. The native provider uses the same drivers
and token lifecycle as foreground effects, with no REVOCATION or auxiliary
owner in a refresh row. The original DHT GET, its
retirement and at most one NAMECACHE update share one budget (30 seconds by
default). The canonical deadline starts at the authenticated cache receipt;
the native deadline is set before the next canonical clock sample. Waiting,
reconnecting and switching phases preserve both deadlines. The cache write
can start only after `Close::Closed` on the original GET. If the deadline
passes while the GET is closing, the candidate is released and the GET is
retained until close is confirmed.

A candidate must be correctly bound, signed, decrypted, fully record-framed and
strictly later than the original authenticated expiration. Candidate work is
finite, and aggregate retained candidate capacity defaults to 512 KiB; each
job owns one bounded label, plus the sole pure hint. Shared native request/frame
limits remain separate. A selected candidate's authenticated expiration is
rechecked before cache admission without repeating signature verification. The
manager returns background Started/Selected/Stored/late/retirement/error
observations independently of caller results. Status1 is a local cache fact,
not a remote publication or replication proof. Exposed cache mutations retain
the native provider's uncertainty and are never replayed.

Zero refresh jobs disables pure hint allocation. Current LocalOnly/LocalMaster
policy still governs each authority; `[namecache] DISABLE=YES` disables
cache use and refresh in normal SERVICE configuration. Background resource or
source failure cannot turn an authenticated foreground answer into failure. Shutdown closes original refresh operations and shared providers; quiescence
includes active/retiring refresh owners. The native foreground keeps one
optional-refresh error plus an explicit omitted count, and separate protocol/
status/expiry observations, rather than an unbounded error list or a fatal
caller-query result.

`Server::enable_interception(source, configuration, interceptor::Limits)` attaches
an explicitly configured DNS PRE_RESOLUTION source before ordinary clients. It
uses the exact same clock Arc and Manager, with a separately branded DNS callback
domain retained by the original Server instance. No self-RPC, extra resolver,
listener or task is created. Parsed questions select an explicit typed zTLD or
administrator suffix mapping. Ordinary non-GNS/malformed/other-profile requests
are forwarded on the original callback; malformed selected mappings are refused.

Interception rows retain callback tokens, fixed Bounds, same-Manager query IDs
and pending output until whole-write/source retirement and original query
cleanup. Manager completion schedules the owning callback; a blocked decision
waits for DNS output credit or expiration. Lost DNS epochs cancel their
original GNS work, and operation retirement releases it even without a
canonical clock sample. Reconnect restores only the subscription. Soft stop
drops unanswered callbacks and drains queued writes before closing the shared
provider. Immediate escalation preserves an already queued source loss.
Packet preparation reuses bounded shared DNS/IDNA codecs and GNS outcomes;
local queue admission/full-write facts are not remote DNS delivery or DNSSEC
verification. Native packet and privilege constraints are documented by the
[DNS host](../dns-service-std/README.md).
