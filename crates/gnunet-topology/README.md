# TOPOLOGY policy

This crate selects HELLO advertisements and connection hints for the
[TOPOLOGY host](../../adapters/topology-std/README.md). The default `no_std`
interface exposes `Limits` and `VerifiedFrame` without allocation. Enable
`alloc` for `Engine`, which takes explicit clock samples, connection
observations and native send receipts.

## HELLO admission

`VerifiedFrame::verify` binds the original HELLO_URI frame to the result of
signature verification. `SignatureProfile::Gnunet029` authenticates metadata
only and grants no address validation or connection authority. The engine
admits unexpired HELLOs with addresses under per-frame and aggregate byte
limits. It preserves the complete message, including reserved and count bytes.

## Advertisement scheduling

Recipients and sources rotate in slot order, excluding self-advertisements.
Successful writes are spaced five minutes apart per recipient by default. A
recipient mask records one bit per source sent in that source's four-hour HELLO
window. Peer rows grow on admission and are indexed by identity. Each row has
one inline mask word; higher source slots reserve more words only when preparing
an advertisement for that recipient. Whole-write receipts do not allocate.

Duplicate HELLOs preserve the current window. An accepted HELLO with a later
expiration or more addresses begins a new revision and clears that source's
bits. A late write for an old revision cannot suppress a replacement, including
after removal and relearning. A reused recipient slot starts with an empty mask.

`advertisement` renews due windows and prepares an immutable intent.
`gossip_queued` records native admission, binding the intent to its original
source, recipient, revision and connection. Source eviction waits for all
admitted sends referencing it to finish or retire, even if its HELLO expires.
`gossip_finished` records whole local CORE payload writes; it does not attest
to delivery or peer authentication.

## Connection hints

Below the configured connection target, the engine assigns strength 1 to
known disconnected peers and strength 2 to connected peers. On the wire these
are best-effort TRANSPORT hints with priority 1 and bandwidth 0. TRANSPORT
discovers and validates the addresses. An unchanged hint preserves its retry
state. The engine reconsiders every minute by default, or earlier when identity,
connections or HELLOs change.

`control` prepares an intent, `control_queued` records native admission, and
`control_written` records the whole local cancellation or suggestion write.
The host supplies original source loss through `controls_retired` and
`connections_lost`. Later work carries a fresh intent.
