# Caller-driven GNUnet DNSSTUB UDP host

The `gnunet-dnsstub-host` package owns nonblocking IPv4/IPv6 UDP sockets
for the pure `gnunet-dnsstub` owner. Its [heap query storage](../../crates/gnunet-dnsstub/README.md#query-storage)
allocates on admission. Enable the SDK's optional `official-dnsstub`
feature to use `gnunet::dnsstub_host`. Construction and configuration do no network
I/O. `resolve` copies bytes and draws unbiased OS entropy; `drive` opens sockets
and performs sends and receives inside an I/O/time-enabled Tokio runtime.
`resolve_vacant` draws among reusable empty slots and returns `WouldBlock`
while all reusable slots are occupied, leaving active queries intact.

Each request slot can retain one lazily allocated socket per address family.
A send attempt enables read interest; the host then polls queued sockets in
readiness order. IPv6 sockets use `IPV6_V6ONLY`. Windows sockets select
exclusive address use and disable ICMP-induced connection resets before bind.
Isolated receive errors emit `ReceiveRejected` and preserve requests, retries
and the socket generation. This includes Winsock `WSAEMSGSIZE`, which has no
known sender. Fatal receive errors emit `ReceiveFailed` and invalidate only
that generation. Each send reports the result of one nonblocking syscall and
keeps the scheduled retry. Reads and due sends take turns across drive calls.

Receive storage is allocated on readability, with one extra byte to detect
oversized datagrams. `start_with_datagram_scratch` lets independent stubs reuse
that space while retaining their own sockets and callbacks.

Callbacks receive a `Datagram` and a restricted controller. They can borrow
its unverified wire bytes with `as_unverified` or keep the original receive
buffer without copying with `into_retained`. `into_reply` lets a validator
check the original datagram and select a downstream transaction ID before the
stub changes that prefix. Large replies keep the receive buffer; small replies
release excess storage for reuse. The controller can add servers, change retry,
resolve, cancel or stop. It cannot recursively drive the owner. `Admission.evicted`
represents a replaced consumer's failure. Stop releases cached socket
references, including inside a callback; cancellation keeps them for reuse.
Dropping a drive future keeps the original request, socket owners and absolute
retry schedule. Dropping the owner releases its socket references.

## Capture-port reservations

`reserve_sockets` binds every configured slot for one family before queries are
admitted; it sends no packet. The returned `SocketReservations` lease retains
the original sockets independently of stub cancellation, stop or drop.
`belongs_to` checks the original socket objects and live core generations.
Keep the lease until every capture filter exempting those ports is closed.

A reserved stub never replaces a failed socket or opens another family. Fatal
socket loss invalidates the lease's match while keeping the bound port occupied;
the capture owner must stop before admitting further queries. Startup binding
failure stops the partially prepared stub. Ordinary lazy stubs retain their
existing retry and socket replacement behavior.

## Response and deadline contracts

A drive deadline bounds the caller's wait and prevents new I/O once it expires.
The raw stub compares the native IPv6 source zone with the configured resolver
endpoint. Configured-source replies may repeat, and retries continue until
cancel or stop. The resolver above
this layer validates DNS ID, QR, questions, names and DNSSEC as required by its
protocol and manages its original request deadline.

`cargo test -p gnunet-dnsstub-host --locked --offline` runs local IPv4/IPv6
UDP lifecycle, filter, cache, cancellation, fairness, oversize and syscall-error
tests. The receive-error generation test explicitly injects that error into the
cache owner; it does not claim the kernel produced the error.
