# Official resolver client core

This code independently implements the v0.29.1 resolver public client's pure
state and IPC contract. It is `no_std` and forbids unsafe code. The default
owner needs no allocator; the `alloc` feature provides a heap-backed owner.
Native hostname lookup and service I/O belong to the host.

## Wire format

`resolver.rs` provides borrowed codecs for the official 4/5 messages. The host
supplies an explicit native `FamilyProfile`: IPv6 is 30 on Darwin and 10 on
Linux; IDs are four opaque echoed bytes. A maximum-length forward frame is
65535 bytes (65518 hostname bytes plus fixed fields and terminating NUL), while
65536 cannot be encoded. Capacity/validation failure leaves output unchanged.
Decoded names retain their raw bytes; reverse callback strings use the first
NUL after validating the required final NUL, matching C.

## Request ownership

`ResolverHandle<R,N>` owns R inline slots and bounds each forward name to N
bytes. `HeapResolverHandle<R,N>` keeps only slot metadata at startup and
allocates the actual name for each admitted remote forward request. Numeric,
loopback and reverse requests do not allocate names. Both owners reserve slots
for pending local tasks, queued requests, sent cancellations and terminal
events. Failed admission consumes no slot or ID. Generation exhaustion retires
slots. Request IDs are valid only in their original owner; equal slot and
generation values in different owners are not detected as foreign.

The host retains immutable configuration/endpoint data, supplying the actual
`check_config` result to `new`/`connect`. Numeric forward requests and the two
case-insensitive loopback names bypass this check; numeric reverse requires it.
Native hostname resolution calls the host gethostname helper then admits
that name through `ip_get`. The separate synchronous FQDN helper must use the
normal build's getaddrinfo behavior; returning a raw hostname would not
complete that API.

## Driving the client

Drive the owner as follows:

1. Admit `ip_get` / `hostname_get` with the original caller timeout and current
   logical UTC in microseconds. Every request retains its original deadline. The
   official u64::MAX FOREVER duration and finite addition overflow saturate to
   a FOREVER deadline; neither produces a finite timer or expires at MAX.
2. Drain **one** `next_event(now)` at a time. After every value callback, permit
   `request_cancel` or other mutations before taking the next event. Fast paths
   are deferred tasks, including timeout-zero numeric requests. `Complete`
   invalidates its token before it is returned. The host must not cache a batch
   of future callback events and deliver them after cancellation.
3. When `connection_needed(now)`, `begin_connection` allocates a virtual MQ epoch
   after the source's 1 ms initial backoff. Socket retries within an immutable
   virtual MQ can retain that epoch. `next_request` encodes and commits only the
   current FIFO head into host-owned immutable transmit storage. A submitted
   envelope is marked sent at MQ admission, matching `GNUNET_MQ_send`, rather
   than waiting for the physical frame to finish writing. If output/host queue
   capacity is unavailable, do not call this admission method yet.
4. Deliver complete incoming `Frame`s through `receive`. A returned value
   borrows only input bytes, so the owner can be canceled/mutated during the
   callback. END queues deferred fallback/terminal events to drain next.
   Unknown IDs and malformed frames retire the connection epoch; identified
   malformed payloads also finish the offending request. Do not report another
   transport loss for an epoch already retired by `receive`.
5. `connection_lost` retries the head with its same wire ID and original deadline.
   Already received reverse-name state is retained, so a later timeout does not
   produce a numeric fallback after a name. Drain ready events before
   creating/sending new transport work; `next_request` enforces this boundary.
6. Call `poll_idle_close` at the scheduled 1 ms idle wakeup, including when it
   returns None: it reclaims canceled tombstones and resets retry backoff even
   when no MQ exists. Close only the returned epoch. `next_wakeup` accounts for
   tasks, deadlines, reconnect and idle close; backoff caps at 15 minutes.

## Cancellation

Cancellation never creates a wire cancel message or a completion callback.
Unsent/local requests are reclaimed immediately. A sent cancel suppresses
callbacks and stays at the FIFO head until END, connection failure, or the
1 ms all-canceled close. If another live request is behind it, it remains
blocked until that drain completes. A timeout removes the original request;
a late reply can become an unknown ID and cause reconnection of the next head.
`disconnect` requires queued remote requests to be canceled/completed and
returns the MQ epoch to destroy. Deferred local numeric tasks are independent,
as in the normal C implementation.

This safe event interface deliberately avoids source UAF behavior: canceling a
numeric/loopback callback cannot free a still-used C pointer or emit the second
loopback/terminal event after cancellation. Unsupported native sockaddr families
and malformed forward AF values are errors, not the C daemon's assertion.
Local `Completion` reasons explain lifecycle state; they are not added wire
fields or remote error acknowledgments. Host numeric fallback formatting still
needs the native inet_ntop-compatible behavior, including mapped IPv6 forms.

## Reference

The pinned source is revision `346358e26d4dcc2dc4f51bef5d52dca29c7d8165`:
`gnunet_resolver_service.h`, `resolver.h`, `resolver_api.c`,
`gnunet_util_lib.h` and registry constants. Rust fixtures cover direct-wire and
state boundaries. The [native Resolver broker and example](../../adapters/resolver-broker-std/README.md#resolver-client-example)
show how to drive queries against a configured service.
