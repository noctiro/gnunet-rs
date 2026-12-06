# TCP communicator core

This `no_std` crate implements GNUnet v0.29.1 TCP sessions and
service-message formats. The facade exposes the pure API as `gnunet::tcp` and
the optional native host as `gnunet::tcp_host` through `official-tcp`.
The default build uses fixed caller-provided buffers. With `alloc`, bounded
record storage, replay operations and receive completion slots grow on demand.
The session reserves a completion slot before offering a receive to TRANSPORT.
Only a queued receive keeps the slot; its original ticket can retire it in any
order.

## Public interfaces

| Interface | Responsibility |
| --- | --- |
| `Session` | Handshake, challenge ACK, ratcheting HMAC, AES256-CTR, REKEY, BOX and authenticated FINISH |
| `Registry` | Unique admission and generation-bound session ownership |
| `Identity::from_keys` | Immutable borrowing of one complete identity key pair |
| `Buffers::borrowed`, `Buffers::allocate` | Exclusive storage for records, replay operations and TRANSPORT completion leases |
| Caller ports | Replay operations and signed monotime |
| `firmware::Driver` | One original stream, synchronous durable replay, clock and local TRANSPORT queue |

Logical absolute time and signed persistent monotime are separate inputs.
Replacing the current PILS identity cannot change an admitted session's
handshake, ACK or rekey identity.

## Replay and cancellation

Replay checks scan the original iterator to END before a final store, including
empty history. The host serializes peer/key scans and commits and retains a write
barrier after callback cancellation. Storage failure closes the affected peer.

Once `send` stages a BOX, its MAC step belongs to the ordered stream. Canceling a
wait retains that work. The shared transmit buffer reserves space before
admission and encrypts the staged BOX in place. `send_parts` accepts a validated
frame prefix and suffix without an intermediate copy. On fixed backing, `WouldBlock`
also means that pending ciphertext must drain before the BOX can fit. Receive
storage grows with bytes received rather than a record's declared size. Hosts
can call `Session::trim_idle_record_storage` when the session has no ready work.
It caps each empty owned direction at 4 KiB of reusable capacity, as physical
retirement does. Partial input, verified records, staged output and fixed backing
remain with their original owner.
Short native writes advance a cursor; unread ciphertext moves only to make
room for another complete record. Graceful `finish` drains admitted records
and emits one FINISH under a fixed five-second target. Repeated close does not
renew the target or admit new sends. An abort physically closes the stream,
reports `native_lost` and retires the original service and write completions.

## Firmware host

Give `firmware::Driver` an already connected or accepted nonblocking stream,
its caller-owned buffers, a clock with trusted absolute time and cryptographic
entropy, a durable replay backend and a local TRANSPORT queue owner. Lend
`wire::MAX_RECORD` receive bytes, `session::CIPHERTEXT_CAPACITY` shared transmit
bytes and `firmware::REPLAY_OPERATIONS` `ReplaySlot`s. Set the same replay limit
in `Policy`. If construction fails, the driver returns the original stream to
its caller.
The driver handles at most one original service effect or socket turn at a time.
Replay reservations settle before socket I/O and before ordinary queue work.
The synchronous TRANSPORT receive callback borrows the original verified BOX
mutably. The driver settles its delivery and erases the storage after the call.
The send callback offers one validated `FrameParts` to the shared transmit buffer.
Keep driving while a turn advances work, and after errors until retirement.
Use the reported socket interest, logical deadline and native stop deadline
when arranging the next wake. Local TRANSPORT output also wakes its original
driver. A successful queue send continuation means ciphertext admission.
`Outgoing::ObserveNative` also reports when the socket has accepted the
complete original BOX. One observation may be pending per driver while
ordinary output continues. The callback reports the native write turn's
elapsed time, or an error if the connection retires before acceptance.
`WaitStream` allows the firmware to wait on the original socket through the
driver. Cap that wait at the earliest TCP or upper-layer deadline.

The board must qualify its storage backend before reporting durable replay
updates or signed-time range reservations. Session and timestamp state do not
require an allocator. Use the
[shared TRANSPORT protocol](../gnunet-transport/README.md) for validation and
flow handling behind the queue.

## Native composition and reference

The [runtime host](../../adapters/tcp-communicator-runtime-std/README.md) multiplexes sessions
and shared services. The [communicator application](../../apps/gnunet-communicator-tcp/README.md)
owns executable configuration and startup. Tokio is a host/test dependency;
the pure crate has no runtime dependency.

See [session design](DESIGN.md), [reference differences](UPSTREAM.md) and
[reference tools](tools/README.md).
