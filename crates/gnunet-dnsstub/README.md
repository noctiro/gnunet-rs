# GNUnet raw DNS stub owner

This `no_std` owner implements the seven v0.29.1 DNSSTUB
operations with explicit request, copied-byte and server capacities. It adds no
wire wrapper. Numeric DNS servers are configured explicitly and inserted at the
list head. Request selection uses up to 256 caller-provided random draws; the
last occupied choice is replaced with an explicit `Admission.evicted` failure
token. The caller must notify that original consumer of failure.

Hosts that queue work can use `resolve_vacant` to select among reusable empty
slots. A full pool returns `WouldBlock` without changing live requests;
exhausted generations return `Capacity`.

## Query storage

The default `DnsStub<R, N, S>` stores queries inline and requires no allocator.
With the `alloc` feature, `DnsStub::start_heap` returns a `HeapDnsStub` using
heap metadata for configured slots. A slot allocates query storage on admission
and may reuse up to 512 bytes on cancellation. Stop and server replacement
release all query buffers. Replacement may temporarily allocate one extra
buffer so a refusal leaves the original request and retry intact. Both profiles
share the same request, socket cache and retry state machine.

## Socket effects and response contracts

`next_action` produces lazy socket-open and send effects. A host reports the
bind result and calls `sent` after a send attempt, including syscall
errors. Retry and the server cursor advance before I/O. Ready sends follow
attempt order even when binds finish out of order. The scheduler indexes
the existing request slots and reports the earliest wakeup independently.
`sent` returns the cached sockets that gained read interest. Socket cache
generations are independent of request generations; cancellation keeps sockets
for reuse. Stop invalidates every token and requires the host to retire its
socket owners.

Responses are `UnverifiedDatagram` values. The raw stub checks the configured
source IP, port and any applicable IPv6 zone, plus the minimum twelve-byte
header. DNS ID, QR, questions and DNSSEC remain caller responsibilities.
Repeated responses leave periodic retries active. A late packet on a reused
cached socket belongs to the current raw callback and still needs higher-layer
validation. A resolver owns its deadline and cancels only after validating or
abandoning its query.

## Native addresses and bounds

Native IPv6 scope and flow values are retained for sending. A scoped source
must use the configured zone, so the same link-local address on different links
remains distinct. The flow label belongs to the datagram. Finite capacity,
generation and scheduler-counter exhaustion return explicit errors.

The core contains no OS socket, clock, entropy source or detached task.
