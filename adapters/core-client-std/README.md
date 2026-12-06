# Native CORE client

`Client<P,S>` and `Monitor` drive official CORE application and monitor IPC over
the existing CLIENT endpoint and common `Framed` owner. Construct with an external
pure `Instance`, subscriptions, explicit `EndpointSource`, and finite `Limits`. The source selects the canonical process clock and Resolver domain. No resolver,
background task, callback registry, CORE service implementation or NSE owner is
created here. SDK feature `official-core-client` exposes `core_client_host`
independently of `official-core`.

## Public interface

`Message::copy_from` creates an immutable, securely erased original source. `Message::try_from_owned` freezes an existing Vec without copying; refusal returns
that unchanged Vec to its caller. `send` retains that same `SendOperation<Message>`; no source is regenerated or
automatically replayed after loss. Retained source allocation capacities (including spare bytes), operation metadata,
retained outgoing frames/bytes and complete receive frames are separately bounded. Every payload write updates the pure original owner before another input
frame can be processed. Full local writing is not remote application delivery.
Host source rows grow on demand. The pure owner selects a slot and the host
reserves that coordinate before either the request ID or the source is committed.
For large sends, the queue keeps a separate CORE prefix and shares the source
allocation. The outgoing budget still charges the complete wire length.

`Activity.payload` contains a `PayloadWrite` only after positive CORE_SEND
bytes. `Progress::Finished(SendFinished)` pairs the terminal byte state with
the result and original source allocation. Both observations carry the same
original send and peer; the peer identifies its connection epoch. The counts
include the IPC envelope. `request_available` observes request, frontier and
native allocation capacity
without reserving it or consuming an ID. This local admission observation is
separate from the later wire SendReady. `poll` and `clock` expose the same driver
and source clock for containing coordinators.

Only a matching READY admits work to the payload queue. If several permits are
waiting for output capacity, their original request order selects the next
payload. A terminal READY rejection, peer loss before writing, or final payload
write schedules the original result before more socket I/O.

## Cancellation and recovery

Canceling a `drive` future preserves original attempts, timers, partial RX and TX. A waiting deadline expires only that wait. `cancel` removes only a wholly
unwritten prepared payload; its already admitted request still drains. A started
payload drains its immutable suffix or its whole physical MQ retires. Peer loss
makes an unstarted payload terminal so that it cannot be sent to a newer peer
generation. Partial payloads retain uncertain delivery semantics.

All events carry original physical epoch authority, and peer events, traffic and
completions retain peer-generation tokens. `Ready.local` is the actual
self-loopback peer. MQ loss retires the original physical owner before pure loss.
`drive` returns old sources in admission order, then old peer-loss notices,
before another epoch starts. `close` uses the same drain before returning
`Closed`. The caller should drain it when it needs terminal results.

A pure receive capacity refusal returns `Capacity(epoch)` and retains the exact
complete original frame. Repeated calls do not partially apply it. Pending
operation completion can free capacity; persistent peer/tombstone exhaustion may
require explicit `reconnect`. A disconnect of one peer never automatically closes
healthy peers' shared MQ. An ordered index finds live peers and retained
request frontiers without moving their slots or allocating a separate map.
An unresolved frontier still counts toward P after a peer disconnects and
is reused when that identity reconnects on the same MQ.

Clock, timer and Resolver refusals preserve their original marked cause until
explicit `recover_ports`. A permanently closed application or monitor refuses
recovery and cannot acquire another clock listener. Recovery replaces only the refused original port work;
it does not swap clocks, invoke hidden host DNS or replay application messages.
CORE validates a traffic notification before returning an owned message. Large
notifications can transfer their receive allocation and expose only the inner
message. A failed copy leaves the complete frame ready for the next poll.
`Message::retained_bytes` gives the allocation charge when sending that message.

The Unix tests cover partial cancellation, exact original sources, loss
and reconnection ordering, canceled waits, retained capacity and source-port
refusals. `native-core-probe` exercises this driver against unchanged normal C
CORE application/monitor IPC. These profiles do not establish remote CAKE,
complete CORE service, native NSE or complete node interoperability.
