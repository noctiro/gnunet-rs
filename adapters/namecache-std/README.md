# Bounded native NAMECACHE service

The host serves official NAMECACHE cache, lookup and delete requests using
shared SERVICE listeners, native peer credentials and the process clock.

## Cache and persistence

`Server::open` takes the caller's explicit `Backend` selection. It acquires the
writer lease and loads the bounded cache for persistent backends. A caller with
an existing memory cache can hand it to `Server::new`. `LocalStorage::Flat`
keeps the latest write per query in memory. On normal close it streams the current blocks into
one private file, synchronizes it before atomic replacement, and synchronizes
directory changes where the platform supports that barrier. After an abrupt
stop, the last published file remains the recovery point.
`LocalStorage::Sqlite` (feature `sqlite`) uses the shared exclusive connection
and updates rows within transactions. `Backend::Postgres` (feature
`postgres`) retains one advisory writer lease and one session. Both databases
validate the persisted query and expiration against the decoded block.
Malformed or oversized storage fails startup.

All backends derive query and expiration from the enclosed block. SQLite,
PostgreSQL and the volatile backend retain the greatest-expiring version.
After reserving reply credit, the cache can take the receive allocation for a
large CACHE request. Its budget covers the whole backing, including the IPC
prefix. If that backing does not fit, the cache copies only the ciphertext.
Live hits return the exact stored block and its expiry. A queued hit can share
the cache backing if it fits the queue's budget; otherwise it copies the visible
bytes. It keeps its original bytes after cache replacement or deletion.
Consumers check the carried-key signature and expiry. Lookup, recovery and
periodic maintenance remove entries with `expiry < now` using the process
clock. A lookup that finds an expired block returns the official empty reply
after removal and, for SQLite and PostgreSQL, after its commit. This avoids
serving that copy after a clock correction. The pinned C SQL lookup can return
expired blocks until maintenance; the reply format is unchanged. SQLite and
PostgreSQL sweep in bounded batches; memory and flat sweep in place.

## Interfaces and request lifetime

`server::Ports` supplies SERVICE options, native access policy and a shared
clock. `server::Limits` bounds admitted sources, framing, TX credits, syscall
slices and source deadlines. The [normal service](../../apps/gnunet-service-namecache/README.md)
maps its configuration onto the shared server across all supported platforms.
`embedded::serve_embedded` binds one owner-only socket in an existing private
directory and announces readiness after storage recovery. The node supplies
the clock and storage and keeps the driver alive through shutdown.

The host reserves reply credit before dispatch and keeps the original input
deadline during output or storage waits. One SQLite or PostgreSQL commit owns
the cache and writer lease until completion, writing from the retained ciphertext.
SQLite operations and flat-file recovery and close run on a blocking worker;
PostgreSQL uses the current async runtime. Socket I/O continues during commits.
Only a successful database commit is acknowledged on the original live
connection. A failed or uncertain commit closes the sources and drops the cache
and storage owner without retrying the write.

The caller invokes `retire_storage` to close the original sockets, settle any
outstanding commit and publish a changed flat file. Soft shutdown drains complete
input and queued output within the caller's grace. Cache memory, source queues
and the pending storage operation have separate bounds.
