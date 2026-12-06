# UDP packet and session core

This `no_std`, unsafe-free crate implements the explicit GNUnet v0.29.1 UDP
packet fields and packet authentication. Its default feature set needs no heap. The `alloc` feature adds bounded sender master ownership, immutable prepared
packets with burned BOX sequence numbers, receiver KID windows and explicit
replay-store admission. Randomness and monotonic time come from callers.

## Wire format

The interoperability profile follows the unchanged official source
`346358e26d4dcc2dc4f51bef5d52dca29c7d8165`, including its KID formula:
HKDF-Extract(salt=BE32(sequence), IKM=master), then HKDF-Expand with
`gnunet-communicator-udp-kid`. LSD0007 instead describes an expand-only KID
formula. No wire negotiation or fallback is invented for that discrepancy.

Initial KX uses Elligator KEM 0x0022, a 48-byte prefix, a 104-byte confirmation,
a purpose33 signature over the complete 112-byte transcript, and AES-256-GCM
with empty AAD. BOX has a 48-byte prefix. Ordinary rekey uses KEM 0x0020 and the
official 36-byte type1462 message. ACK is the exact 72-byte type1460 message. Padding uses type1461 and caller-provided entropy. All cryptographic
algorithms are shared with `gnunet-session-crypto`; production uses no C FFI.

## Receive admission

`Receiver::initial` authenticates before calling `ReplayStore`. Its trait is a
required gate, not an implementation of durable persistence. The finite unit
store only proves trait behavior. A backend must bind local identity,
remote sender and monotonic time in its own namespace, persist atomically with
an exclusive writer fence, and keep ambiguous outcomes quiescent until resolved. Neither the unit store nor the normal C packet helper proves that requirement. The fixed C verifier authenticates purpose33 but does not itself implement the
persistent monotonic-time gate required by LSD0007.

`Receiver::prepare_boxed` authenticates a BOX and reserves any rekey and refill
effects. `Receiver::prepare_initial_opened` stages a verified exchange for
durable replay admission. Both guards borrow the receiver and the used scratch.
They expose output sizes and selector changes without releasing the message or
ACK values. The dispatcher can drop the guard to refuse admission without
consuming a KID or committing a replay stamp.

`commit_into` checks spare output capacity, commits the receive state, then
appends the exact message to the caller's reserved buffer. It erases the used
scratch on return. Dropping either guard also erases that scratch. Callers that
need a separate owned message can use `Receiver::boxed` or `Receiver::initial`.

Sender and receiver master tables allocate as masters are admitted. The tables
move handles without relocating the stored keys, which are erased on retirement.
The sender pads and seals Initial and BOX packets in their final owned buffer.
Its checked datagram layout determines both application MTUs and the rekey
extent. The native host selects the official layout from the actual socket
family; rotation and liveness policy carry no datagram size.
`Sender::prepare_acknowledgement` reports a positive credit delta before the
sender changes its credit or clock, so the adapter can reserve an effect first. The
receiver counts unconsumed selectors per window. Receive plans borrow the exact
public selectors to add or remove, so a dispatcher can reserve its index changes
before commit. Used selectors stay in the cache until the original window prunes
or retires them, so ordinary receipt still detects replay.

Within a window, cached selectors stay in sequence order. An index on the first
byte narrows the lookup before the receiver compares the entire KID. New
windows allocate for the initial grant; the first refill reserves the growth it
needs before consuming a KID or exposing more credit.

## Component observers

The `udp_packet_oracle` example is a finite component observer using public
fixture seeds A=[3;32], B=[5;32], ordinary official TEST type0/counter messages,
entropy for KEM/padding, and public metadata only. Open verifies the
three packets, both ACKs, authenticated metadata and fixture padding extents.

The packet component profile covers initial exchanges, BOX/rekey packets and
malformed authenticated fields. It checks C structure layouts separately from
packet authentication. Stored vectors and component observers do not identify
the current normal daemon or its runtime ownership behavior.

This evidence establishes packet components only. Native UDP sockets, IPv4/IPv6
MTU behavior, transport IPC/backchannel lifecycle, PILS identity ownership, NAT,
durable replay persistence, scheduler/resource teardown and complete UDP or Node
interoperability remain separate required work.

## Sender recovery

BOX preparation prefers the newest usable ACK-confirmed master. A retained
sender can therefore recover after a peer loses volatile receive keys and
accepts a fresh initial exchange, without first spending stale older credit. Original sealed packets keep their key/sequence and old grants are not refunded
or revoked. This is an internal selection policy: official formats, KIDs,
CMAC/AEAD checks and per-master sequence/byte limits remain unchanged. It differs
from the selected C source's oldest-first scheduling and requires independent
C peer qualification; matching that internal order is not a wire requirement.
