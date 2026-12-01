# Shared process Resolver broker

[inventory.json](inventory.json) records the selected public/behavior interfaces
and reference source anchors.

## Contract

One `broker::<R,N>` returns a shareable `Context` and a unique `Driver`. All
clones share the ResolverHandle, remote FIFO, counter, backoff and timer state.
The driver owns the connection attempt and receive cursor. When a connection
is already active, synchronous admission can queue the next original frame
before the driver polls again. Only the driver advances write cursors. The
wire uses official type 4 and 5 messages with the caller's native AF profile.

`connect(Configuration)` owns a new selected cfg identity; `connect_live` retains
an explicitly mutable store. Selection resets backoff1ms without wake/I/O or
replacement of a live MQ. Admission reads current selected check_config without
resetting backoff, using the core's dedicated admissibility port. New MQ creation
validates current selection and caches TCP; its later Unix attempts retain that
MQ's original live store even if selection changes elsewhere.

Admission reserves a remote MQ credit and allocates exactly the request's
encoded length before assigning a core ID. Each credit owns its frame. The
driver writes bounded slices of that allocation. The credit remains while the
core request may retry or its original queued bytes still need to drain, even
if the request times out. External requests cannot consume the credit reserved
for the driver's own lookup.

The shared frame reader allocates response bodies after validating their header
against the configured limit. A reverse-name `Delivery` owns the response
buffer and exposes only the validated C-string prefix. While a lease is held,
the next core callback or timer effect waits. Dropping a waiting future
preserves the query; dropping the `Query` cancels its original subscription.
Dropping the driver closes the socket and reports `OwnerLost`. Explicit
`Driver::disconnect` closes synchronously once remote operations are canceled
or complete.

PROGRAM can call `Context::connect(config.duplicate()?)` before main. It does not
need driver authority just to select cfg. The independent RuntimeClock has
sample/revision/poll_changed and permits backwards logical time. Admissions use
the original logical deadline with saturating addition; the driver recalculates
remaining Sleep after revisions. A drive budget is always Tokio time. PROGRAM implements the reverse clock trait, avoiding a dependency cycle.

The shared CLIENT hook uses one explicit `ResolutionContext` port. Every
service endpoint in one process domain must reuse the same broker context. TCP
success retains the original DNS drain lease inside Connection; subsequent
addresses are ignored, DNS END retires only that lease, and the service
stream stays usable. No `getaddrinfo` fallback substitutes for ordinary DNS. Configured CLIENT, ARM, monitor and STATISTICS constructors require this shared
context, as recorded in [INTEGRATION.json](INTEGRATION.json).
