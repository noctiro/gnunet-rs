# CADET application service core

`service::Service` handles ordinary CLIENT IPC using caller-supplied tables and
payload slots. The native adapter supplies the socket driver; peer channels,
tunnels and connections have separate owners.

## Accepted MQ and native output protocol

`Service::new(instance, local_peer, clients, ports, channels, messages, limits)` borrows finite storage. `attach()` is called only after an application socket/MQ was accepted. It returns the original private branded `Client` generation; there is no Init or Connect packet. `receive(client, Request)` processes that exact original input. Protocol/policy errors are explicit `Result`; the native listener retains the original input for temporary table Capacity or closes its physical source for permanent bad-client violations. Valid late unknown DATA/destroy/receive_done is ignored. `progress()` binds one own-peer opening channel to a currently registered listener.

Before preparing output, reserve the final immutable native frame object and any queue metadata, using `next_output_len(client)`. Call `prepare_output(client, final_frame_bytes)` only after all such fallible native allocation/admission preflights succeed. It encodes the exact official ordinary IPC frame and returns `Prepared` with `Output` and borrowed bytes. Freeze and retain those exact bytes externally; the shared source pool may already be reused after the copy. There is one pending original output per MQ. A cancelled waiting future is not cancellation of that output. Retain a temporarily unqueued original frame or physically stop/detach the original MQ; never regenerate or route it to another MQ. Call `exposed(original_output)` only on positive physical output and `written(original_output)` only on a complete original frame write. Local send credit becomes usable only at written ACK. Native DATA write releases the sender's local retention, while the receiver still separately owes application receive_done. Neither fact claims remote application processing.

The channel table keeps an endpoint while a frozen old control for its raw local number remains pending on the same MQ, preventing that number from being reused before the old frame settles. The pending token itself preserves the old channel generation even if the source later closes. Stop the original socket/read/write cursors before `detach(original_client)`. `Loss` preserves its original pending output and exposed state; all owned ports revoke, loop partners receive destroy intents, dispatched remote opens get explicit cancellation intents, and remote bindings get explicit close work. No channel or payload is replayed to a new MQ.

## Shared bounded memory and liveness

`ClientSlot`, `PortSlot` and `ChannelSlot` hold metadata. A shared `MessageSlot`
pool holds payloads. The first `clients.len()` slots reserve one ingress slot per
MQ and must each fit `remote_payload_bytes`. The remaining slots hold local
source credits and outgoing data. At least `channels.len()` of them must fit
`max(loop_payload_bytes, remote_payload_bytes)`. Reserved credits leave one
baseline slot available per possible unfunded endpoint and share surplus slots
up to the four-message window. The pool orders source slots by capacity and
indexes their availability to select the smallest fitting free slot. An
endpoint's send window owns each reservation from credit preparation through
payload transfer, and keeps the original receipt until the send settles.

`MessageSlot::new` borrows fixed memory. With `alloc`, `MessageSlot::lazy` starts
with a capacity limit and acquires backing for an outgoing credit or incoming
payload. ACK preparation reserves room for the full granted payload before the
ACK can be written. An in-limit DATA reuses that reservation. Loopback encoding
or peer admission releases the source slot; only the destination frame write
or peer channel ACK replenishes the send credit, respectively.
`message_bytes(message)` previews retained payloads and rejects stale tokens.

Defaults are window four, local loopback full string 65523 bytes, remote whole payload 64348 bytes. Constructor bounds and peer `send_capacity()` produce a permanent transportable payload limit before any ACK grant. Native tunnel/CORE composition must additionally preflight its encrypted/CORE framing bound before accepting an open as usable, and configure the peer/service payload policy accordingly. There is no private fragmentation header or tail truncation. A credited over-bound remote whole string is explicit `Rejected { TooLarge }` plus channel retirement, not endless resource Pending. The ordinary official IPC inner message validator still caps each individual inner message at 64348 bytes. A valid empty C2S string represents zero messages, consumes/recycles only its source reservation and produces `Event::Empty`, not a fabricated peer or application delivery.

## Local application behavior

Outgoing application IDs are at least 0x80000000; incoming IDs begin at zero and advance monotonically without reuse on the same accepted MQ. Wire IDs are never Rust owner authority. Multiple clients may register the same hash; a duplicate within one client is refused, and only the owning client may close a registration. Closing a port leaves already bound channels intact. New own-peer requests wait for a listener and use two local channel endpoints, including when both endpoints share one physical MQ. Incoming announcement must actually finish writing before that endpoint receives credit or DATA.

Wire lookup and output selection traverse only channels of the original MQ.
Control frames retain slot order, credits rotate among eligible endpoints,
and eligible DATA is selected by its original acceptance order.

Full validated inner-message strings are preserved byte-for-byte in local and remote service payloads. The current official public C CLIENT API injects only the first inner message into its application callbacks; preserving a full string at the service wire layer does not claim that C application callbacks consume a concatenated tail. Creation options are ignored and emitted as zero, matching current official application behavior. No custom private options mask is invented.

## Peer port composition

Foreign peer lifetimes are held by the external coordinator through private `Binding`, `Admitted`, and `PeerDelivery` capabilities, not stored inside recyclable local metadata.

The channel owner indexes vacant slots and pending local or peer work inside
the caller's channel table. Dispatch skips ranges without matching work and
retains channel slot order for open, cancel, receive acknowledgement and close.
Send selection compares the oldest queued payload of each eligible channel.
The index only selects candidates; the original generation and peer owner
still govern admission, delivery and retirement.

1. `next_open()` dispatches an original `Open` but grants no credit. The coordinator allocates a monotonically fresh raw peer CTN in the existing tunnel, establishes an actual `peer::ChannelOwner`, and drives tunnel/connection outputs. Only `peer_opened(open, &mut actual_owner)` can bind it after Ready and exact local/expected remote/port/direction checks. The one-time `claim_application()` prevents reassigning a used owner. `accept_peer()` attaches a Ready listener to a currently registered port and creates a low-half application endpoint. The coordinator decides whether to wait for a registration or close the peer channel when no port is registered.
2. `next_send()` previews the original payload and returns its `Send` effect.
   Use `effect.channel()` to choose its `Binding`, then call
   `admit_send(effect, binding, &mut owner, now)`. It verifies the owner and the
   original queued head before transferring the payload. Compatible owned slots
   move backing storage; fixed or smaller slots copy. Refusal leaves the payload
   queued. `send_completed(admitted, &owner)` reads the original peer send's
   terminal outcome. `PeerAccepted` replenishes local IPC credit; remote
   application processing is separate.
3. `receive_peer(binding, &mut owner)` validates and transfers the next in-order
   payload to the original MQ's ingress slot before advancing the peer ACK base.
   Retain its `PeerDelivery`. A fully written IPC DATA followed by the
   application's receive_done makes `next_receive_done()` available.
   `peer_receive_done(effect, original_delivery, &mut owner)` releases the
   original handoff. Early or duplicate application ACKs are ignored; replayed
   callbacks are rejected.
4. Application teardown produces `next_close()`. Close/retire the original peer owner and settle or retire every original physical attempt first; `peer_closed(close,binding,&owner)` requires its Closed state with no pending original attempt before releasing binding metadata. Actual backend loss is `peer_lost(binding,&closed_owner)` followed by that same close path. A dispatched but not bound open remains in `canceling_open()` until its original external work actually stops, then `open_failed(open)` retires it. No default success substitutes for external peer work.

Private Rust generations prevent stale local callbacks only. They do not permit reusing old raw CTNs in one logical tunnel: the coordinator must continue the existing peer `Numbers` allocator. Only a true new tunnel/key namespace after old crypto/skipped keys/ports have retired can reset that wire namespace. This service does not add restart or clear that obligation.

## Host interfaces

The [native adapter](../../adapters/cadet-std/) composes this owner with listeners,
the peer coordinator and persisted origin monotime. Management IPC uses the
adapter's coordinator state and returns `Unsupported` on this application port.
