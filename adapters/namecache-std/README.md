# Bounded native NAMECACHE service

The host serves official NAMECACHE cache, lookup and delete requests using
shared SERVICE listeners, native peer credentials and the process clock.

## Cache and persistence

`Server::new` selects a memory cache. `Server::new_persistent` acquires the sole
writer lease for a private directory and restores structurally valid, unexpired
query records before the caller signals readiness. The file backend stores one
opaque encrypted block per query, synchronizes each replacement file before
atomic publication and synchronizes directory changes where the platform supports
that barrier. Recovery moves structurally checked file buffers into the cache. Windows
supports normal restart recovery with native file flush and rename operations.

Both backends derive query and expiration from the enclosed block and retain the
greatest-expiring version. Lookups return the exact stored block and its expiry.
Queued hits share compact cache buffers and keep their original bytes after a
replacement or deletion. If a buffer has spare capacity, only the visible bytes
are copied so the queue cannot pin more ciphertext than it charges.
Consumers check the carried-key signature. Maintenance applies the strict
`expiry < now` predicate using the process clock. The file worker selects
and removes a bounded batch, then compacts the in-memory index. A sweep is
rescheduled when no rows are expired at the sampled cutoff. The logical clock
target survives a clock rollback.

## Interfaces and request lifetime

`server::Ports` supplies SERVICE options, native access policy and a shared
clock. `server::Limits` bounds admitted sources, framing, TX credits, syscall
slices and source deadlines. The [normal service](../../apps/gnunet-service-namecache/README.md)
maps its configuration onto the shared server across all supported platforms.

The host reserves reply credit before dispatch and keeps the original input
deadline during output or storage waits. A blocking file operation owns the
cache and writer lease until completion, and writes from the retained ciphertext.
Source readiness and deadlines are indexed. Storage completion makes waiting
requests eligible one at a time, and a completed write releases output credit.
Socket I/O continues while the file operation runs. If storage fails, the host
closes the sources and returns the error. A persistent change is acknowledged
after its commit succeeds, on the original live connection.

The caller drives the server and closes the original sockets on shutdown.
`finish_storage` collects the outcome of any final file operation. Soft
shutdown drains complete input and queued output within the caller's grace.
Cache memory, source queues and the pending file operation have separate bounds.
