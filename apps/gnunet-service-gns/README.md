# GNS SERVICE

Native GNS 500/501 IPC service on Linux, macOS, FreeBSD and Windows. The same
Server, resolver engine and dependency owners serve all native platforms.

## Usage and startup

`gnunet-service-gns -c configuration` uses standard SERVICE `-c/-d/-h/-L/-l/-v`
options and the selected Logger. Unix adopts original descriptors, prepares
TCP/inherited listeners before configured `USERNAME`, and creates local endpoints
after the identity transition. Windows selects native activation, original-process
detachment, configured account verification and a qualified parent connection.

`[gns] UNIX_MATCH_UID` defaults NO; `UNIX_MATCH_GID` defaults YES on Unix and
NO on Windows. Explicit Unix credential checks remain explicit requirements;
Windows endpoints use native private ACLs. Normal shutdown defaults Immediate.

Listeners, Server and dependency factories precede flushed READY output and the
parent acknowledgement. The shared acknowledgement driver has one finite native
bound and observes stop/logging errors. This observation does not promise future
health or successful upstream resolution.

## Resolution and native providers

The service keeps one process SharedClock and
one Resolver broker/Driver. NAMECACHE and DHT share bounded multi-operation
clients; REVOCATION keeps its genuine one-request native MQ. Individual source
or query failures leave unrelated queries live. Exposed NAMECACHE writes are
not replayed on recovery. Retained DHT read intents keep their original GetId,
source generation and deadline.

The installed DNS factory uses the actual `with_dnssec` validator. Its complete
chain/denial implementation is integrated independently; an unsupported
security record or algorithm is an explicit failure, never a fabricated secure
answer. GNS2DNS nameserver hostnames and system address queries use the shared
Resolver and its configured policy. Explicit `RESOLV_CONF` selects numeric
wire DNS for GNS2DNS nameserver lookup. Delegated DNS queries and DNSSEC
validation use the original raw DNS owner, with the same exchange bounds
through UDP/TCP, referrals and aliases. The Resolver returns no DNS TTL, so
system address records have a configurable lifetime of 60 seconds by default.

Named BOX/SBOX selectors use the operating system's protocol and service
databases through a bounded worker. A registry miss falls back to the
published GANA assignments. An unmapped service name is tried as a numeric
port. Selectors without a mapping remain literal SBOX labels.

Setting either `[gns-rust] PROTOCOLS_FILE` or `SERVICES_FILE` selects the
bounded files profile, prepared at startup. An unspecified counterpart uses
`/etc/protocols` or `/etc/services` on Unix, and `protocol` or `services` under
the Winsock `DatabasePath` on Windows.

When a raw DNS operation needs bootstrap endpoints, it reads one bounded snapshot
from the configured `RESOLV_CONF` file, `/etc/resolv.conf` on Unix, or Windows'
configured DNS endpoints. The snapshot preserves endpoint order and IPv6
scope and applies to that operation only. These numeric sources do not apply
per-domain system DNS policy. `INTERCEPT_DNS=YES` attaches the configured ordinary `[dns]` CLIENT with the
standard PRE_RESOLUTION subscription. Its original callbacks select typed zTLDs
or configured `[gns] .suffix` public zones and use the same retained GNS Manager;
non-GNS, malformed and other-profile questions are forwarded unchanged by their
original callbacks. Malformed queries in the selected namespace report an error.

## Interception and resource limits

Interception resource controls in `[gns-rust]` are MAX_INTERCEPT_REQUESTS(default
MAX_QUERIES,max4096), INTERCEPT_PACKET_BYTES(default65507,max65519 IPC payload),
INTERCEPT_SOURCE_BYTES(default4MiB,max64MiB), INTERCEPT_ARENA_BYTES(default2MiB,
max16MiB), and INTERCEPT_WORK(default8MiB,max64MiB). Records/bytes and original
callback lifetime reuse MAX_RECORDS/MAX_RECORD_BYTES and QUERY_TIMEOUT. Packet
workspace follows input/results up to its cap. Actual privileged DNS
service/helper deployment remains a separate platform dependency; READY reports
configured owners and does not assert packet interception or IP delivery.

Each DNS callback retains its physical token/epoch and original logical/native
targets across Manager backpressure. Only a GNS result is projected into a
reply; local decision admission and whole IPC write are distinct observations. Source loss cancels original lookups and never replays old callbacks or bytes on
a new epoch. Soft shutdown drains its original decisions/query retirement on the
same Manager/clock before closing the provider. Immediate shutdown physically
closes the original source while retaining any earlier loss observation.

`[gns-rust]` controls explicit resource policy: MAX_QUERIES (default32, max64),
MAX_CLIENTS (32), MAX_CLIENT_CALLS (2*MAX_QUERIES), MAX_CALLS_PER_CLIENT (8),
MAX_CLIENT_OUTPUT_FRAMES (8), MAX_CLIENT_OUTPUT_BYTES (8*65535), IO_SLICE_BYTES,
MAX_STEPS, MAX_RECORDS, MAX_RECORD_BYTES, MAX_RECURSION_FRAMES and MAX_SERVERS. QUERY_TIMEOUT defaults180s for the complete original call, INPUT_TIMEOUT15s
from the first input byte, DNS_EXCHANGE_TIMEOUT2s, and SHUTDOWN_GRACE10s for an
explicit Soft stop. These are Rust bounds, not copied C queue/timer internals. A second stop or the first Soft grace expiry escalates to Immediate without
renewal. RESOLV_CONF, RESOLV_CONF_BYTES, PROTOCOLS_FILE, SERVICES_FILE,
DNS_EXCHANGES, SYSTEM_ADDRESS_LIFETIME and RESOLVER_* bounds are also explicit.

## Cancellation and recovery

GNS restores its authenticated expiration evidence before reporting READY. The
default checkpoint directory is `${GNUNET_DATA_HOME}/gns/expiry-rust-v1`.
The managed root is `GNUNET_HOME` when it contains the data home, or
`GNUNET_DATA_HOME` otherwise. The service can create this root when its parent
qualifies as a private service namespace. In other deployments, provision the root
before starting the service.
`[gns-rust] EXPIRY_DIRECTORY` can select another absolute directory after path
expansion and requires its parent to exist. Configurations with neither path
keep evidence in memory. A chosen checkpoint that cannot be opened, restored or
synchronized prevents startup. Results and
cache writes that depend on new evidence await a confirmed cut within their
original deadlines. Other lookups continue during the write. On failure the
service reports the original error and refuses work that needs uncommitted
evidence until restart. See the [checkpoint contract](../../adapters/gns-service-std/API.md#expiry-checkpoint).

Every post-Server exit enters original-owner cleanup: peer FDs close, only
their original queries cancel, original operations retire under their existing
native bounds, then the original shared Resolver Driver disconnects and drops. Subscription revocation is not described as shared wire retirement. Queued
responses are not called Written; positive write prefixes and discarded suffix
bytes remain diagnostic facts. No timeout or Drop is renamed an operation END. One fixed slot per native error/report category plus explicit total counts
bounds process diagnostics; later causes are omitted as recorded counts, not
silently accumulated forever. Selected Logger, original body, IPC, cancellation,
Resolver, output and close failures remain independent typed causes.

Normal cache hits with less than five minutes left can start an independent
bounded refresh while returning the original authenticated answer promptly. `[gns-rust] MAX_REFRESHES` defaults8 (0 disables, max64), `REFRESH_BYTES` defaults
512KiB (aggregate selected-candidate capacity), and `REFRESH_TIMEOUT` defaults30s
for the entire new original GET-through-cache operation. Disabled refresh skips
unused refresh budget/timeout preparation. `[namecache] DISABLE=YES` disables both
ordinary cache use and refresh. Native NAMECACHE/DHT row capacities include the
foreground-plus-refresh total through checked addition. Local-only lookup policy
still prevents remote refresh at that authority.

The same existing DHT/NAMECACHE clients, shared clock and broker drive actual
background work; there is no detached task or extra Resolver. Original GET
retirement precedes at most one fresher validated cache insertion. Caller query
identity, deadlines and answers remain independent. Optional-refresh failures
have bounded nonfatal diagnostics; late cache statuses and original
retirement reports remain observations. STOPPED includes bounded refresh
counts, without claiming remote publication, durability or measured performance.

## Source layout

`unix.rs` and `windows.rs` own process activation, privileges and listeners.
`foreground.rs` connects native stop notifications, readiness and logging to the
[GNS host](../../adapters/gns-service-std/README.md), which owns configuration
validation, the service loop and Resolver retirement.
