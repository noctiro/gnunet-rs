# CADET protocol owners

This `no_std` crate implements the CADET protocol. Callers supply tables,
clocks and physical I/O. The [native adapter](../../adapters/cadet-std/)
connects these owners to sockets, CORE and PILS.

| Feature | What it adds |
| --- | --- |
| Default | Application client IPC, port registration and channel flow control. |
| `service` | Local application service, management counters and reliable plaintext channels. A remote channel takes authenticated plaintext from a caller-owned tunnel. |
| `peer-engine` | `service` plus the connection routing book, key exchange and authenticated [tunnels](TUNNEL.md). |
| `alloc` | On-demand bounded payload slots for service and peer state. Without it, slots borrow caller storage. |
| `shared-frame` | `peer-engine` and `alloc`, with immutable frames shared between the routing book and its I/O owner. |

## Application client

`client::Client` uses caller-owned port and channel slots. `Instance`, `Epoch`,
`Port`, `Channel`, `Transmit` and `Delivery` tokens identify their original owner;
wire channel integers never replace that authority.
The channel slots also hold a radix index for wire dispatch. Removing or
recycling a slot leaves all other channel handles in place.

Prepare writes into caller storage, retain those bytes immutably, report actual
physical exposure, then report the complete original write. Only a service ACK
grants send credit. Receive completion requires the original single-use Delivery.
Physical loss retires channels and retains logical listening ports for explicit
reannouncement. Application data is never replayed automatically.

## Service lifecycle

Explicit Destroy releases the application's raw channel number while the
original peer channel can still drain. A replacement uses a new typed slot and
generation. An active duplicate is a conflict. Original immutable output or an
unissued remote-close notification for that number temporarily refuses a new
CREATE with WouldBlock. Destroy may cancel only an unissued notification; a
later failure cannot issue an old raw Destroy for the replacement endpoint.

`Service::retire_ingress` fences an original lost MQ before its previously
accepted Destroy drains finish. It rejects new commands, revokes ports and
closes other channel work. Existing drain effects keep their original owners;
new client output and remote opens are not admitted. The native owner enforces
the original finite drain bounds, stops physical I/O and eventually calls detach.
Detachment preserves original pending-output and exposure facts. No clock,
socket or replacement source is created by these transitions.

## Peer channels and send selection

`peer::ChannelOwner` uses bounded send and receive slots for OPEN proof, wrapping
message numbers, ordering, selective ACKs, application credit and original-message
retransmission. Its tunnel port supplies authenticated input and retains
immutable output through physical settlement. Peer acceptance is separate from
remote application delivery.

The channel owner selects due output and exposes its exact encoded length.
The tunnel controller checks the route, then encodes and encrypts directly in
the Book frame slot. A refused slot leaves the same packet due. Successful
admission installs the attempt; reliable DATA stays in its send slot for retry.

`Service::next_send_where` considers each ready channel's oldest unadmitted
payload, applies caller eligibility and preserves global order among candidates.
`admit_send` checks the queued head and transfers it to the bound peer owner.
The four existing TX records track admissions without a second queue. A full
peer window does not block sends on unrelated ready channels.

## Peer routing

`connection::Book` borrows its neighbor, route, replay and frame storage through
`BookStorage`. Its `RouteStorage` includes two `u32` index words per route slot.
The CID index uses the full 256-bit connection label. The endpoint index
groups origin and destination routes by full peer identity, so selection,
keepalives and peer closure visit only that peer's paths. Both indexes leave
route records in their original slots until all frames and notices drain and
the caller releases the route. Input still requires the original CORE neighbor
generation; lookup does not authenticate a peer.

`Book::next_frame` selects from the eligible heads of the neighbors' queues.
Control and key exchange frames precede encrypted traffic; publication order
breaks ties within a class. Each neighbor must be ready and have no active
physical write. Closing the port's shared output capacity also pauses frame
starts, route selection and keepalives without changing the queued frames.

`Book::releasable_route` returns the next route in the order its work drained.
A terminal frame still pins its route until `release_frame` returns its slot.
Other retired routes can be released while that frame or a teardown notice is
still outstanding.

Each route also takes a `RouteWorkSlot` for its alarm and control output
indexes. Drive `Book::tick` at `next_maintenance()` and after a frame release
makes output eligible. Opening deadlines and relay idle expiry remain armed
while a CREATE retry or teardown notice waits for frame storage. A shorter
control frame can use an available slot that cannot hold a longer CREATE.

## Diagnostic drops

`CADET_DROP_CADET_MESSAGE` applies to the original application channel. The
client retains its immutable transmit token; there is no service ACK or replay
across source loss. One opaque two-byte selector replaces the previous value;
zero clears it and unknown channels are ignored. The next matching peer
plaintext is discarded before encryption or CORE queueing. Selector bytes match
the encoded peer header directly, without byte-order reinterpretation. Local
loopback and unrelated packets do not consume it.

`Emission::Dropped`, Sent and physical failure remain separate. Exposed attempts
cannot become diagnostic drops. Reliable DATA/OPEN retain their original MID and
payload for bounded retry; dropped ACK/OPEN_ACK/DESTROY consume only the selected
control attempt. For [interoperability qualification](../../spec/gnunet/external/RELEASE.md#services-and-peers),
distinguish injected loss from [C discovery and channel failures](../../IMPLEMENTATION_STATUS.md#cadet).
