# Official PEERSTORE service core

This `no_std` crate implements the GNUnet 0.29.1 STORE, ITERATE_START/NEXT/STOP and MONITOR_START/NEXT service protocol. `Service::new` borrows caller-supplied client and operation slots. With `alloc`, `Service::new_growing` creates bounded tables whose rows and buffers allocate as clients and operations arrive.

## Protocol and storage

The official wire codec is `gnunet_wire::official::peerstore`. Numeric fields are big endian and request IDs are per connection. GNUNET_OK is 1 and SYSERR is -1. STORE option 1 is REPLACE; the pinned C backend treats other raw values as MULTIPLE. Iterators use an implicit first credit of one and subsequent rounds capped at 256. STOP reads the entire official u32 ID. MONITOR_NEXT has no request ID; notifications use ID 0. Initial enumeration reaches SYNC after a successful end of scan. NEXT does not replay updates skipped while a monitor had zero credit.

`Storage` is the synchronous port. An external worker can use
`begin_store`/`complete_store` and `scan_request`/`scan_started`/`complete_scan`
with caller-supplied buffers. With `alloc`, `begin_store_frame` and
`complete_store_frame` share an immutable request with the worker. Suitable
receive storage moves into that request. Growing slots reject completions for
a different allocation, even when its bytes match.
`start_scan_query` reserves one record credit and returns an independent
query. Growing operation slots share their immutable selector with the
worker. `complete_scan_frame` takes a canonical stored row and writes the
issuing operation's request ID into the RECORD header. An admitted scan
reserves both record credit and its client's active response slot. STOP,
slot reuse or physical source loss makes old scan receipts stale.

## Client and operation lifetimes

Each client slot retains one active response, STORE, or scan reservation.
Control replies are inline. Credited monitor updates can wait in a FIFO
bounded by record count and retained bytes. Growing slots allocate that
queue on demand. Allocation-free callers supply its slots through
`ClientSlot::with_monitor_queue`. A monitor that skips enumeration sends SYNC
before its first queued update. For growing slots, `output_frame` lends the RECORD prefix
and shared record tail to the send queue. A canonical STORE can supply that
tail to every eligible monitor, with one common prefix and independent credit
and write cursors. Padded input is re-encoded with canonical strings. Each
source releases its reference after a full write or detach. Operation slots
retain only their filters; scans advance through backend UIDs.

Ready scans, pending SYNC, output notices and source faults are indexed in the
slots themselves, including with caller-supplied storage. `scan_request_where`
skips clients whose storage port cannot admit another job, preserving their
cursors and credit. `take_ready_output` transfers a readiness notice; the core
still owns the original frame until completion or detach.

The native adapter reports admission, positive writes and full writes with the
`Output` token. These receipts do not establish remote application
consumption. Detach follows physical connection retirement and reports the
pending output or STORE at that point. An admitted storage write can still
finish after its connection closes; `externally_committed_frame` lets a
confirmed late commit notify other live monitors. Unknown storage outcomes
cannot emit a success result. The native adapter closes a monitor that exceeds
its output budget without spending unfulfilled credit.

## Trust

Record peer identities and HELLO values are cache claims. Access derives only from IPC admission policy; neither a key name nor a claimed peer grants PILS signing authority or authenticates addresses. HELLO verification remains the consumer's explicit responsibility.
