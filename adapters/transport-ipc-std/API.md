# TRANSPORT IPC host API

`Server` drives the [TRANSPORT engine](../../crates/gnunet-transport/API.md)
over accepted IPC sockets. The caller provides time, discovery and storage
ports. Dropping a poll future leaves the sockets and their cursors owned by
the server.

## Native framing and storage

Native writes offer up to 32 KiB per turn, or up to 64 suffixes in one
untracked vectored write within that byte limit. Typed origins use tagged
one-frame writes; report positive progress before reading a service response.
Cancellation preserves the original cursor. Only wholly unwritten frames can
be discarded without closing the connection.

CORE SEND reserves space for the communicator prefix when both fit the
receive limit. Admission can then move the original payload into the output
FIFO. Whole direct input can likewise transfer to CORE without copying the
payload. Each recipient of a shared frame tracks its own cursor. Remaining
wire bytes decrease after writes, while the retained allocation may outlive
the written prefix. Queue-budget exhaustion closes the slow client;
allocation refusal while growing FIFO metadata retains the exact popped
effect for supervision. Closing the owner wipes any retained bodies.

Handle `Step::InputRejected` as a known-queue numeric UPDATE refusal without
closing the communicator. `Step::AddressRejected` reports a refused ADD
without ending that source. `Step::WorkDeferred` consumes the input once;
drive `poll_retry_deferred` explicitly for the
[retained send](../../crates/gnunet-transport/API.md#deferred-work).
Clock refusal before I/O leaves the input untouched. Other failures cannot
be assumed safe to retry.

Drive `discover` alongside I/O and timers. Keep the same `AddressSource`
instance for its opaque continuations. A temporary `WouldBlock`, `Capacity`
or `NotReady` reschedules the original cursor; other errors leave the lease
with the caller. Pausing leaves the candidate unconsumed. An authenticated
address moves to `AddressStore::cache_address` with its original expiry.
The [colocated journal](../transport-peerstore-std/README.md#peerstore-journal)
or the [standalone service](../../apps/gnunet-service-transport/README.md)
owns the cache. Its write outcome is independent of later IPC.

An asynchronous authenticated-address STORE holds its domain-output FIFO
position. Socket readiness and eligible communicator maintenance can progress
with preflighted output capacity. CORE, application and monitor business heads,
as well as new listeners, stay behind the barrier until settlement.

### Monitoring

The server handles standard MONITOR_START and LINK_LIST requests on their
original connections. Continuous observation retains each update in order.
One-shot END means enumeration finished, not that all bytes reached the
caller. A full or failed monitor closes with `Step::MonitorRetired`.
Each observer holds at most `max(queues, peers) + 1` frames and
`max(queues, peers) * 149 + control_bytes` retained bytes.

A DV listing requires a `NativeObserver` over the current Actor and Bridge;
an active DV source without its observer refuses the query. Established
visibility uses installed paths. Distance counts intermediate peers and
communicator names come from direct queues to the first hop, with duplicate
prefixes removed. Retiring the source closes its listings. The reported
Flow task count is zero; unmeasured Flow/DV RTT is FOREVER.

The [native observation client](../transport-application-std/src/observation.rs)
is available as `gnunet::transport_observation` with
`official-transport-observation`. It keeps the request, rows and matching END
on one physical epoch. EOF, malformed replies, cancellation and timeout
return loss rather than END. An explicit read-only restart keeps the overall
deadline and begins a new epoch; it cannot merge snapshots or restart a
completed one-shot. The client filters extra initial rows sent by the pinned
C service; a missing MONITOR_END still leaves the one-shot incomplete.

## Original native retirement observations

Each connection has separate finite lifetimes for the socket, partial input,
output head and DV work. The partial-input deadline starts on its first
positive byte; later progress does not renew it. Application clients do not
need an INIT or first-frame declaration. The guard checks overdue DV work
by deadline, breaking ties by connection then admission order. Closing the
connection clears its deadlines and wakes before its slot is reused.

`take_native_retirement` returns the first unread retirement, the coalesced
count of subsequent retirements and any independent engine-close error.
The record identifies the original client, work and local cause without
retaining a payload. Consuming it leaves routing and cancellation unchanged.

The host may move a complete DV frame into the engine inbox while the Actor is
full, retaining its original source and both deadlines. This frees the native
head for later SEND_ACK controls, without returning input flow credit or
authenticating the body. Source retirement prevents admission by a replacement
Actor.

`NativeObserver::ready` must return `Admit` before native enqueue. `Deferred`
retains the same frame and targets; `Retiring` yields to the original
parent's retirement without further native I/O. Without an observer this
port returns `Deferred`.

A parent DV cancellation reports `TransferUnsent` only if all original
chunks are found and reclaimed before native admission. After the
[original Job and local chunks settle](../../crates/gnunet-transport/API.md#direct-queues-and-transmission),
`TransferSettled` retains the exact local outcome and leaves the shared
connection live. On deadline the guard first cancels the original Job.
If chunks are exposed, uncertain or unlocated, it retires their original
source. Cancellation restores only provably unused route reservations.
Historical FLOW consumption is reconciled through the normal exchange.
