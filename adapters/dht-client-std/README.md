# Native official DHT client

`gnunet-dht-client-host` combines the independent DHT logical owner with the
[shared CLIENT channel](../client-std/README.md). The caller drives one bounded
observation at a time.

## Public interface

The default client supports GET, PUT, monitors and reading the DHT service's
HELLO URL. `hello-offer` adds `offer_hello`, which verifies a URL before
submitting it. Use `offer_hello_with_limits` to bound the input bytes,
decoded address bytes and address count for that submission.

Dropping `drive` preserves original connect attempts, partial RX/TX and logical
intent. Closing or reconnecting first retires native IO; outstanding one-shot
notices retain their original MQ owner. Port failures remain retained until
explicit recovery. A closed client cannot allocate another listener.

`Progress::Written` and one-shot `Outcome::Written` are local byte-transfer
observations. Neither proves DHT acceptance, network delivery or persistence. No peer identity is inferred from a connected Unix socket. `Received` owns a
complete bounded observation and offers borrowed official decoding.
GET results use frame-sized receive buffers. A matched result moves its
allocation to the caller so another owner can retain the payload without
carrying spare capacity from the receive cache.

`poll_with_input(cx, deadline, receive)` exposes the same owner to callers with
bounded input capacity. With receive=false, it neither reads nor dispatches
complete retained input; original clock, connection, output/partial FIFO and STOP
progress remain enabled. The caller polls again when its input capacity opens. The existing `drive` wrapper uses receive=true. A wait deadline remains an
observation bound, not proof of cancellation or physical quiescence.

`take_completion` consumes an already-retained original one-shot notice without
sampling a new clock or performing IO. A caller can observe Written/Lost
before deciding whether a still-live operation requires cancellation.

The Unix tests force one byte per IO, one output frame and one original attempt. They exercise partial GET cancellation followed by its exact STOP, canceled
wait futures with retained partial responses, PUT cancellation, truncated EOF,
fresh-MQ reconstruction and no uncertain PUT replay. Port tests check retained
clock refusal and listener release.

## Checks and examples

Build the `normal_dht` example with `--features hello-offer` for the single-node
C service comparison. It exercises data exchange, HELLO offers, monitors,
restoring queries and known-result filters, and STOP.

## Cancellation and recovery

`retire_io` physically detaches the original MQ or pending connection attempt
without a clock sample or replacement IO. A present epoch settles its original
one-shots as Lost; their terminal notices remain available through
`take_completion`. A missing epoch returns None and does not assert that no
native connection attempt existed. Later explicit driving can create a fresh MQ
for safe retained reads or independent new operations; issued PUTs never replay.
DHT reserves the source-domain timer when configuration, connection or stream
failure selects a retry. Timer refusal follows the original failure observation
and requires explicit recovery. Deliberate retirement adds no delay and preserves
the original timer. Failure backoff resets only after a complete
valid response addresses an original live query, monitor or HELLO request; an
empty attachment followed by EOF retains failure pacing. Permanent `close`
cancels pending retries and disables further operations.
