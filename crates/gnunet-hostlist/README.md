# GNUnet HOSTLIST core

`Advertisement` encodes the official CORE message (type 160, URI bytes, final
NUL) and decodes the URI up to the first NUL. `Frames` walks concatenated
message frames in a bounded HTTP body. Both are available without allocation.

## HELLO inventory

With `alloc` enabled, `HelloFrame::verify` checks the original binary frame at the
supplied time and derives its official URI. It preserves the selected
[HELLO signature coverage](../gnunet-hello/README.md); `Gnunet029` authenticates
metadata only.

`Core` grows the inventory up to `Limits::hellos` and charges retained frame and
URI capacity against `Limits::hello_bytes`. It tracks the earliest expiry to skip
unneeded pruning. Once an expired entry is removed, clock rollback cannot revive
it; a check made after the current time is also excluded from publication.

## Bootstrap and learning

The core alternates configured and learned URLs when learning is enabled and
bootstraps below four non-self CORE links. It applies bounded retry backoff and
tests at most one new advertisement every three seconds. A learning test reserves
space for a new URL or replaces a learned URL on success. Only a complete round
without invalid frames admits the candidate. Store receipts are tracked separately.

There is one active download. `finish` requires its original `Job`;
`retire_without_time` can retire it without recording a timestamp. Restoring URL
history does not restore a live source or a verification result. The
[native adapter](../../adapters/hostlist-std/README.md) drives HTTP, CORE and
PEERSTORE.
