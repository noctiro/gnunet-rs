# TCP communicator host

Communicator owns one process-level PEERSTORE and TRANSPORT IPC pair and one communicator registration. Its bounded peer table gives each physical session an independently owned socket or retained connect future, engine, ciphertext cursors, send queue and receive credits. Queue, PEERSTORE request and incoming-flow IDs are allocated across the process. Local session generations and service epochs are routing metadata and add no protocol bytes.

## Native ownership

The host's connection/session/service owners are shared across Linux, macOS,
FreeBSD and Windows. Local service streams and peer carriers retain their
original source identities. The IPC link uses [shared framing](../service-runtime/README.md#framing-and-cancellation).
Disconnecting retires the input and output of the original connection. Only
frames admitted while offline wait in the bounded FIFO for explicit attachment.
Each IPC read/write step offers at most 32 KiB to the socket. Peer TCP sockets
borrow read windows on demand once input is available. When a peer cannot
advance, a small unread tail can move into a compact buffer and return the
window to the shared pool. The pool keeps at most one spare and releases it
when the last session retires. The four-byte preamble and small retained tails
stay inline with their original peer's read cursor.

An admitted large TRANSPORT SEND transfers the original receive allocation to
the peer's waiting queue, retaining at most the fixed SEND prefix in addition
to the message. Received peer messages and variable address announcements go
directly into their outgoing IPC allocation. Fixed control messages use a
small shared buffer.

Normal PROGRAM startup, paired replay storage and native process epochs are
owned by [the TCP runtime](../tcp-communicator-runtime-std/).

## Session and service contracts

Pass the connected `ServiceConnections { peerstore, transport }` to
`Communicator::new`. Admit peers with `admit` or `admit_connecting` and drive them
with the process `Clock` and `ReplayHistory` ports and entropy. Session objects
own their caller-provided backing. The caller supplies the PILS identity,
sockets, listeners, configuration, reconnect attempts and persistent signature
monotime. Logical deadline time can regress and is separate from signature monotime.

CREATE requests are retained in a bounded owned queue. Their CreateId capabilities bind the original process, service epoch and request serial. created requires this capability and reports connect-attempt admission, not successful authentication. Shutdown refuses queued and later CREATE requests and finishes existing peers. Service loss retires the old callback epoch; reconnect registers once and reannounces surviving queue identities. A failed or canceled wait never fabricates an application ACK.

Received messages retain their original flow callback until the matching official flow-ID/peer ACK or service failure. Each peer advertises the finite limit of its waiting-send queue. Its local send continuation admits ACK and then one additive capacity frame exactly once, retaining the original owner between those stages even with a one-frame IPC budget. Neither admission claims remote delivery. Unexpected excess SENDs remain in the bounded original input frame while peer writes and service TX continue; capacity pressure does not report a broken TCP route.

Waiting SENDs take the original IPC allocation when it fits the new frame's
cache size. An oversized cache stays on the link and only the payload is copied.
After BOX staging, the link can reuse the erased allocation at an empty input
boundary without waiting for the send continuation.

Session, replay, receive callback and waiting-send storage grows on demand within
configured limits. The scheduler rotates through shared service directions and
ready peers. A peer is polled after native readiness, a local state change, or a
timer. Effects blocked on shared service or replay capacity are retried on the
next owner poll. Each ready peer rotates through its connect, read, write and
effect tasks. An idle peer releases oversized empty protocol buffers; busy
peers reuse their backing. A retired peer's waker cannot schedule a successor in
the same slot. Live session rows are packed, so the row allocation can shrink
after a burst even when a survivor still uses a high slot number. Stable slot
metadata retains readiness and the original native, protocol and session timer
order. One native wait arms the earliest handshake bound.
`retire_next` returns the oldest closed session whose original receive and
replay callbacks have settled. Pending callbacks hold only their own session.

Terminal native sessions withdraw their queue through one common bounded DOWN
path before clearing unsent requests. Already prepared BOX/ciphertext and active
continuations retain their original core/MAC owner while graceful close drains. A replacement TRANSPORT source reannounces only surviving established queues;
old MIDs, pending result stages and their capacity are never rebound to it.

Replay history is scanned completely before one final REPLACE. Only PS
records and END drive the iterator. The same-source durable local floor is
compared after ReplayStart admission, without creating NEXT/END or callback
credit. Before each original STORE byte string is admitted, the production
ReplayHistory port waits for the bounded ledger worker receipt and the
original frontier minimum-generation durability barrier. The host indexes
replies by their original PEERSTORE request ID and queues local retirement when
a session starts closing or its remote work ends. A claim holds its session
until both the original remote work and local worker debt retire. Queuing is not
persistence or a remote STORE_RESULT. An older late remote REPLACE cannot lower
the local max floor. Catalog capacity and failures are explicit, with no silent
eviction.

The standard product entry is `apps/gnunet-communicator-tcp` (binary
`gnunet-communicator-tcp`), composed with `adapters/tcp-communicator-runtime-std`. It uses the
shared PROGRAM/configuration/logger, original PILS/Resolver/services, same
Clock, listener/NAT source owners and paired persistent ProcessPorts. The
runtime performs V2 min0 intent/Unbound1/min1/Bound2 initialization or actual
same-ID complete-catalog recovery, and drains/joins the original worker before
any original Quiescent proof can clean an epoch. V1 is explicitly refused.

Driver remains a one-session facade for controlled component fixtures. The old
`normal_peer` and `normal_multi_peer` example executables have been removed;
their loopback/READY_FILE observation setup and process-local UTC signature
stamps are not alternate production entry points. Use the standard configured
binary for normal process operation. This host crate does not depend on runtime
or provide a fake durable history implementation to keep those old observers
buildable.

Tests retain native loopback stream I/O, cancellation and clock cases and exercise process/epoch capabilities, simultaneous connect futures, generation retirement and the same-peer scan/store barrier after the original session has physically closed. Actual C multi-peer observations remain separately scoped to communicator/TRANSPORT integration; they do not establish CORE or an independent Rust TRANSPORT service.

The normal runtime consumes that source-recovery API instead of closing its
whole Pool on a shared TRANSPORT I/O loss. `transport_online`, `transport_epoch`
and `transport_reannounced` expose only physical/source/write facts to
that original owner. Address admission refuses an offline MQ, so an unsupported
old effect cannot silently enter a future source. Reannounced observes settled
REGISTER/queue intents and a physically drained current IPC FIFO; it is not a
remote ACK or an ordering barrier ahead of RX. A shutdown manager cannot accept
a replacement TRANSPORT connection. No key, peer stream, prepared ciphertext
cursor, PEERSTORE history or old callback epoch is recreated by attachment.
