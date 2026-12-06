# Native SECRETSHARING service

`gnunet-secretsharing-host` serves the official SECRETSHARING IPC. The
[service application](../../apps/gnunet-service-secretsharing/README.md) binds
listeners and supplies configuration, access policy and process lifecycle.

## Operations

- `GENERATE` (780) accepts threshold one with an empty roster or a roster
  containing only the configured local peer. The local job samples a
  scalar from `1..q` and computes `g^share` once. The commitment is both the
  public key and the sole row's sigma in `SECRET_READY` (783). Other rosters or
  thresholds are unsupported because of the
  [official FAIR construction limits](../../crates/gnunet-secretsharing/README.md#fair-construction).
- `DECRYPT` (781) adopts the supplied share. The
  [decrypt owner](../secretsharing-decrypt-std/README.md) checks and uses a
  single member's scalar directly. Multi-member rosters publish signed partials
  through CONSENSUS even at threshold one. The owner verifies the contributions
  and binds their interpolation to the original public key. A successful
  decryption returns
  `DECRYPT_DONE` (782) with success one and the plaintext. A concluded round
  without a quorum returns success zero and 128 zero bytes.

`Sources::cooperative` binds the configured signer to the CONSENSUS endpoint
and its limits. `Sources::local` uses only the public identity and clock for
singleton generation and decryption.
The server rejects requests needing an unavailable source before granting an
operation permit. `IndexOrder` selects the source ABI for the native-endian index column of
a C share; it defaults to the local target's byte order.

## Ownership and deadlines

One connection owns one request. `Server::poll` drives that connection and its
dependencies; dropping a wait on progress preserves their state. A second
request, EOF or cancellation retires the connection first, then closes its
dependencies and erases private work. An interrupted contribution or signing
operation is never replayed.

A complete decrypt request moves into a zeroizing owner. Large receive buffers
transfer their allocation; small frames use the shared reader's bounded copy.
Generation binds the roster to the configured peer before queuing the session
and timing. The server can still observe EOF while a request waits for its permit.

The original request deadline can shorten the finite admission bound. Queue
waits, retries, arithmetic and partial writes never extend it. Singleton
operations can prepare before the requested start and release results at or
after that time. Dependency retirement precedes result delivery. Reports distinguish
completion from a partial or complete local response write.

## Limits and shutdown

The server budgets connected clients, active operations, frame capacity and
total retained memory. Idle clients cannot consume the last operation's memory
reservation. Singleton arithmetic uses fixed storage and bounded work turns.
The application documents the
[configuration defaults](../../apps/gnunet-service-secretsharing/README.md#resource-policy).

Graceful shutdown stops admission and lets requests finish within their
original bounds. Immediate shutdown cancels every connection independently;
one cleanup failure does not prevent the other connections from retiring.
