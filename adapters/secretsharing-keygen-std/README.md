# SecretSharing generation stages

This optional API implements the commitment, reveal and aggregation stages of
GNUnet distributed key generation. The normal SECRETSHARING service handles
single-participant generation separately. It does not start general generation:
the upstream [FAIR response format](../../crates/gnunet-secretsharing/README.md#fair-construction)
cannot represent general proofs.

## Public interface

Construct `Sources` from the Ed25519 signer for `[PEER] PRIVATE_KEY` and a
CONSENSUS endpoint. `Request::from_frame` accepts one complete generation
request (780). `Generation::new` consumes the sources and request with resource
limits and an absolute deadline. Poll `progress` for stage events. Dropping a
pending observation preserves work; `close` cancels both computation and any
live CONSENSUS connection and returns its recorded progress.

## Commitments and reveals

Round one includes the local signing peer if absent, sorts the roster, rejects
duplicates and validates the threshold and carrier size before key generation.
It signs the commitment under purpose 21. Remote commitments must have an
original roster member's signature and a valid public modulus. The first valid
commitment occupies the member's row. A received element cannot replace the
locally produced commitment. The protocol does not sign the session identifier.

After its own INSERT and CONCLUDE have been written and CONSENSUS has concluded
(525), the first round transfers its closed state to `Round2`. The reveal keeps
the same CONSENSUS endpoint, session, roster, commitments and signer. It starts
at the original midpoint and keeps the original deadline. Purpose 22 covers
the local reveal. A missing key or unrepresentable FAIR response fails local
reveal construction.

The local reveal counts only after its INSERT is written. Remote rows must
come from the current CONSENSUS connection and cannot claim the local row or
replace a valid contribution. The owner verifies one remote reveal at a time
while its writes still progress. Finalization requires the second round's JOIN,
INSERT, CONCLUDE and actual CONCLUDE_DONE (525).

## Results and limits

Only a closed second-round transcript can enter finalization. The finalizer
aggregates complete contributions in original index order and can encode
the standard secret-ready response (783). The number of ready peers may be
zero or below threshold, and the local peer may be absent. Such results must
not be treated as usable decryption shares.

Limits bound roster size, frame storage, math work per poll, key search and
memory retained across stages. Each report distinguishes a local signature, a
whole CONSENSUS write and a remote observation. Cancellation releases the
signer reference and drops secret work; the application owns any other
references to its configured key.
