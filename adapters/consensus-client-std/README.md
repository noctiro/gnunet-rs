# CONSENSUS client

`gnunet-consensus-client-host` runs one configured CONSENSUS session using the
official JOIN (520), INSERT (521), CONCLUDE (524), received element (523) and
conclude done (525) messages. The caller drives I/O and owns service startup.

## Session

Create a `Client` with an `EndpointSource`, `Join`, `Limits` and `Bounds`, then
drive it with `progress` or `poll_progress`. Insertions can queue before JOIN
finishes. JOIN, INSERT and CONCLUDE write in order; `Written` reports a whole
local write. `Done` requires receipt of the official completion message after
CONCLUDE finishes writing. Elements and read failures remain observable before
CONCLUDE. `poll_transmit` drives writes without consuming additional input.

Matching types and payloads inserted locally are suppressed via bounded SHA-512
fingerprints. Each `Observation` owns the original remote frame; `element()`
borrows its validated type and payload without decoding it again. Large element
frames transfer their receive allocation when it fits the wire-size budget.
Smaller frames can use the connection cache and are copied if that cache exceeds
the budget. Callers holding observations own and account for their allocations.

The fixed C service sends ordinary INSERT values with type zero. Its conversion
for nonzero received types differs, and nonzero-type C interoperability has not
been established.

## Limits and recovery

`Limits` bounds the write queue and fingerprint table. The shared framing layer
bounds receive storage separately. The JOIN deadline caps the caller's bounds;
setup, writes and partial input have their own deadlines. Partial reads do not
reset the input deadline.

Cancelling a progress wait preserves queued requests and native cursors. A
connection attempt can retry before attachment. Closing, dropping or losing an
attached connection retires its epoch without reconnecting or replaying writes.
`Loss` reports the cause, the unfinished input prefix length and unfinished
request receipts, including written prefixes. These receipts do not imply
service processing.
