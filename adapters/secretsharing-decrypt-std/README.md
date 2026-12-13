# Native threshold decryption

The decryption owner processes an official `DECRYPT` (781) request using the
configured node key and, for a share with multiple members, CONSENSUS. The
[service](../secretsharing-std/README.md) writes the resulting `DECRYPT_DONE`
(782) frame.

## Request and identity

`Request::from_owned_frame` adopts the zeroizing frame and checks the share
extent, threshold, local row, participant limits and times. `IndexOrder` selects the
source ABI for the serialized original indices. The local row must name the
Ed25519 public key of `[PEER] PRIVATE_KEY`. Only the cooperative operation
retains the signing key.

`Sources::local` needs only the configured public identity and clock.
`Sources::cooperative` owns the signing key and fixed CONSENSUS endpoint, uses the
endpoint's clock, and takes the CONSENSUS queue and frame limits separately.
`Sources::bind` produces the request accepted by the computation owner. It
rejects a foreign local row, a missing endpoint, or an oversized CONSENSUS JOIN
before taking an operation permit. Every multi-member roster uses CONSENSUS,
including a one-of-many share:
one valid contribution can decrypt it, but the other participants still
expect this node's contribution. Cross-node operation requires CONSENSUS and
SET to route the configured roster identities through CADET. See the
[routing limit](../../IMPLEMENTATION_STATUS.md#secret-sharing) for the current
reference stack.

## Contributions and results

A singleton validates the ciphertext and checks that the local scalar
matches both its row commitment and the group public key. It decrypts without
signatures, random draws or CONSENSUS and waits until the requested start
before releasing the result.

For a larger roster, the owner validates the ciphertext, roster, commitments
and local share before opening CONSENSUS. It signs the exact purpose-23 region
with the configured key. Local construction binds the checked scalar, original
roster row and ciphertext to the signed element, so interpolation can retain
that contribution without verifying it again. Received proofs pass signature
and DLEQ verification against the same roster and ciphertext. Only a verified
proof claims its roster position; invalid proofs do not block a later valid one.

For cooperative decryption, JOIN preserves the original peer order and times;
the session ID is SHA-512 of the original 256 ciphertext bytes. A held inbound
element pauses reads while INSERT and CONCLUDE can still drain. The local proof
counts toward the result only after its full INSERT, the full CONCLUDE and
the original CONSENSUS DONE (525). Interpolation uses original indices and
must reconstruct the supplied public key before unmasking the plaintext.

A completed quorum yields `success=1` and the 128-byte plaintext. A concluded
round with too few distinct verified contributions yields `success=0` and
128 zero bytes. A malformed request, cancellation, deadline, or lost source
does not produce a completed round or a result frame.

## Resource ownership

One owner retains the original deadline and active arithmetic. Cooperative
work reserves space for the bounded roster and peer index, verified partials and interpolation,
with at most one queued remote element and one active verifier. The request and caller
deadlines cap all work; retries do not renew them. Dropping a progress future
leaves the operation intact. Closing the owner retires its connection and
erases private work. Its report distinguishes the signature, contribution
writes, 525, rejected proofs and terminal outcome.
