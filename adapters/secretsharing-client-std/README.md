# Native SECRETSHARING client

`gnunet-secretsharing-client-host` is a caller-polled client for the official
`secretsharing` endpoint. Each `Client` owns one connection for a generation
request (780 → 783) or decryption request (781 → 782). It reports the service's
result without performing local cryptography. In the umbrella SDK, enable
`official-secretsharing-client` and import `gnunet::clients::secretsharing`.

## Singleton example

Start [the service](../../apps/gnunet-service-secretsharing/README.md) or include
the [optional ARM profile](../../tools/xtask/node/README.md) for on-demand
activation. Pass the absolute `[secretsharing] UNIXPATH` to the example:

```sh
cargo run --locked -p gnunet-secretsharing-client-host --example singleton -- /path/to/secretsharing
```

The example requests a threshold-one share, checks its public group key,
encrypts a fresh sample locally, and sends the original share back for
decryption. It prints only success; the share and plaintext stay in memory.

## Operation contract

`Client::new(source, &request, limits, bounds)` freezes endpoint selection and
copies the exact request into zeroizing storage. Configured endpoints use the
caller's clock and Resolver. Dropping a pending `drive` or `poll_progress`
observation keeps the same connection attempt and partial I/O. The client
retries connections before attachment within the original bounds. An attached
request is never replayed.

Reads and writes progress independently. A complete reply before the whole
request was written is a protocol error. An accepted reply has the expected
message type and shape and satisfies the configured frame and roster limits.
The client closes the connection before reporting a result. `Written` reports
local bytes only; `Loss` records EOF, error, deadline or cancellation and
retains partial write and response receipts. Native errors remain accessible
through `Error::source`. The protocol has no request ID or cancellation
acknowledgment; closing the connection cannot undo a peer contribution.

## Results and limits

`Share::view` borrows the serialized roster, threshold, secret and native index
column. Large share replies reuse the receive allocation; `Share::copy_from`
makes an explicit copy. `Decryption::plaintext` borrows the 128-byte plaintext
only when the service reports a nonzero status. Use `success()` for the raw
status and `bytes()` for the complete reply. Result owners erase their storage
on drop and expose neither `Debug` nor `Clone`. The client checks wire shape,
not group membership, share validity, proofs or decryption correctness.

Only one request and one response are buffered. By default, `Limits` permits
frames and I/O calls up to 65,535 bytes, and rosters up to 2,045 participants.
A decrypt request can carry at most 401 participants. A configured frame cap
must still fit a 540-byte request with an empty share. The default timeouts
are 30 seconds for connection and initial request I/O, 30 seconds for the queued
write and 15 seconds from the first partial response. Each is clamped to the
caller's original `Bounds`; partial I/O cannot extend a deadline. Wire start and
deadline values are sent unchanged and remain independent of these local bounds.
