# Official ARM operation core

The core implements GNUnet v0.29.1 ARM/monitor messages and pure operation
ownership in safe, allocation-free `no_std` Rust. Native processes and service
composition belong to the [ARM host](../../adapters/arm-service-std/README.md);
command behavior belongs to the [ARM application](../../apps/gnunet-arm/README.md).

## Wire ABI

Select `ArmAbi` for the peer's layout with the [wire codec](src/wire.rs).
With 8-byte alignment, RESULT and the LIST_RESULT prefix are 24 bytes; with
4-byte alignment, they are 20. A LIST_RESULT entry is 28 bytes in both profiles.
Rust pointer width does not select the peer ABI.

The [reference helper](normal_bytes.c) constructs frames with unchanged official
headers for comparison against the [Rust codec driver](examples/wire_trace.rs).

Decoding accepts unknown status values and nonzero reserved or padding bytes.
List string offsets may point inside another string if an in-range NUL follows.
Exit status is unsigned (`0xffff` is 65,535). Encoding zeros padding and
rejects requests over 65,535 bytes. Unregistered message types are ignored;
malformed messages of registered types take the MQ error path.

## Caller state and host contract

`Client::new(operations, frame_slots, aggregate_tx_bytes, epoch, abi)` borrows initialized caller slices. Metadata is small, with one aggregate frame byte pool independent from65535 maximum individual frame width. Caller may safely fallibly reserve/initialize Vec backing or use no_std static slices. Nonzero epochs must not be reused resetting the same backing. Operation/connection/TX tickets carry original scope and non-reused generations. Finite slot/generation/wire-counter exhaustion refuses admission atomically; unlike C's theoretical uint64 wrap, a Rust owner never reuses an exhausted wire counter.

`take_effect(now)` leases real-MQ Connect, StartArm or CloseStartupSignal. Repeated calls retain the same outstanding effect. Report MQ creation/config failure separately from OS socket connection retry, then send the queued TEST. Only TEST confirmation sets currently_up. Pending failure callbacks drain before reconnect. Ordinary remote START/STOP/LIST have no implicit deadline and are not replayed after MQ loss. CANCEL suppresses callback authority while an already queued MQ frame still executes. Source-result callbacks with the other registered response kind retire silently when no matching callback type exists.

`take_frame`, `frame`, `frame_written`, `current_frame` retain original immutable bytes across partial writes/canceled drive calls. A host driver must persist its cursor and not report full frame write before completion. Local full write never means remote ARM processing. Aggregate compaction preserves a leased frame and old TX/MQ completions cannot release a replacement.

`receive` returns an owned Event or a successful List view borrowing the RX frame. Dispatch callbacks synchronously after each transition and drain next_event before further I/O. Callback authority retires before exposure. The list cannot outlive RX storage and a frame borrow cannot survive mutable write completion; exact-code UI tests plus successful controls check these public types.

ARM-self STOPPING becomes a waiter until MQ loss, then yields SentOk/Stopped before remaining Disconnected callbacks and connectionNO. This is the source API's MQ-loss observation, not waitpid proof of process death. A canceled waiter retains a callback-suppressed tombstone; Rust does not reproduce C's NULL callback. A second waiter uses the correct original operation for its NotKnown result instead of C's mismatched callback/closure. Explicit disconnect reclaims the separate waiter rather than retaining C's leaked object.

Local start of ARM itself when confirmed up queues asynchronous AlreadyStarted followed by a repeated connectionYES if still up. Otherwise StartArm requires a host report. The host must perform official configuration/libexec/command/stdio/signal-pipe work; the core never fakes it. A genuinely returned read pipe waits at most the original60s; readiness/EOF/expiration all notify the stored startup result, not a fabricated Timeout or readiness guarantee. Cancel/EOF during a leased startup retains original resource ownership until the report; cleanup closes only that original signal endpoint, never claims the child was stopped. Explicit disconnect closes the logical owner after immediate failure/resource obligations drain; returned MQ identity is a required host close obligation.

`Monitor` is separate, queues MONITOR rather than TEST, receives STATUS without an initial snapshot, preserves source current0/2ms/4ms…15min retry, and never resets it on status. The source5s INIT_TIMEOUT macro is unused and no artificial deadline is added. Real initial/retry MQ creation failures return explicit Unavailable observation (C service=NULL/statusSTOPPED); retry-time failure does not fabricate another retry timer. Stop returns the original MQ close obligation and rejects all later old-epoch input.

## Host interfaces

- [ARM client adapter](../../adapters/arm-client-std/README.md): connections and
  native launch effects.
- [ARM service core](../gnunet-arm-service-core/README.md): server state and
  [C reference behavior](../gnunet-arm-service-core/UPSTREAM.md).
