# GNUnet threshold mathematics

This crate implements the threshold arithmetic and proof transcripts used by
GNUnet SECRETSHARING. The [service](../../adapters/secretsharing-std/README.md)
owns peer identity, IPC, CONSENSUS rounds and request deadlines.

## Public interface

| Cargo selection | Provides | Public facade feature |
| --- | --- | --- |
| Default | Fixed-storage ElGamal, singleton shares, signed partial decryption | `secretsharing` |
| `alloc` | Polynomials, rosters, aggregation and interpolation | `secretsharing-alloc` |
| `fair` | Paillier-backed FAIR construction, equation checking and receiver recovery | `secretsharing-fair` |

The two features are independent. All profiles use [EdDSA](../gnunet-eddsa/README.md)
for peer signatures and SHA-512 for transcripts. The caller supplies entropy.

## Group and value types

`Group` uses the reference 1024-bit parameters. `Element` holds a canonical
residue; `MembershipJob` checks membership in the order-`q` subgroup.
`Subgroup` represents checked public keys, commitments and partial decryptions.
Its identity element is valid for an aggregate share of zero. `Scalar` imports
values in `0 <= s < q`. Scalars and plaintexts own zeroizing storage.

Plaintext import reduces any 128-byte representative modulo `p`, including zero.
Ciphertext parsing preserves both original 128-byte fields for signatures and
challenges. Arithmetic requires a nonzero subgroup element for `c1`; `c2` can
be any residue. Local encryption rejection-samples a nonce in `0 < k < q`.
For singleton decryption, `LocalDecryptJob` checks the supplied scalar against
both public commitments before removing the mask. It needs no proof or entropy.

## Polynomial generation and aggregation

`LocalShareJob` creates a degree-zero share without a roster allocation.
Shamir generation samples nonzero coefficients; both scalar and commitment
evaluation use Horner's method at `original_index + 1`, including 65536.
Round one commits to the SHA-512 hash of the encoded constant commitment.
An owned evaluation returns its polynomial with the scalar so the next
participant can be evaluated without copying secret coefficients.

`AggregateJob` accepts unique peers and original indices. Each contribution
supplies one commitment per coefficient and a scalar matching the local
polynomial point. The job sums those scalars modulo `q`, multiplies the
coefficient commitments and evaluates the aggregate commitment for each row.
`AggregateMaterial` preserves the requested threshold, including when the
selected rows are empty, insufficient or omit the local peer. Consumers that
need a usable decryption roster call `Roster::check`.

## FAIR construction

The prover and checker compute one challenge: SHA-512 over the 516-byte
ciphertext (including its operation counter), followed by `h` (128 bytes),
`t1` (128) and `t2` (512). The digest is an unsigned big-endian integer.
Neither response is hashed. `FairEquationCheck` checks group membership,
unit conditions and both public equations; its result certifies those checks.

`FairProver` draws a 2048-bit nonce `beta` and computes the full integer
response `z = beta + e*x`. The GNUnet field holds only 128 bytes. If the nonce
alone or the resulting response does not fit, the job erases its state and
returns `Source(TooLarge)`. Reducing `z` modulo `q` would change the Paillier
equation. The [implementation status](../../IMPLEMENTATION_STATUS.md) tracks
the upstream changes required for general distributed key generation.

## Partial decryption

`PartialProver` checks `sigma = g^share`, computes the partial decryption and
both commitments, and hashes bytes `72..744` of the original element. Its
response is `(challenge * share + beta) mod q`. A caller can sign the purpose-23
region locally or use an external signer through `UnsignedPartial`.
`PartialVerifier` binds the signature, peer, original ciphertext, subgroup
memberships and both proof equations before returning a `VerifiedPartial`.

`Roster` keeps the supplied row order. Its checked peer index uses two bytes
per position and lets the receiver and combiner borrow an exact member by
identity. Roster positions are independent of interpolation indices.

`CombineJob` requires a quorum of distinct verified rows for the checked
roster and ciphertext. It checks the interpolated commitments against the
aggregate public key before unmasking the plaintext. The Lagrange weights
need one inversion of the public denominator product and linear storage.
A singleton has weight one and needs neither interpolation storage nor powers.

## Receiver-side recovery

`FairRecoveryJob` recovers a bounded rational from the original Paillier
plaintext and modulus following Fouque–Stern §3.2. It checks the congruence
for `0 <= a < 2^1024` and `0 < |b| < 2^512`, then returns `a/b mod q`.
The fixed-width algorithm runs 2048 Euclidean turns, followed by a modular
inverse. The round owner still authenticates the sender and checks the
recovered scalar against its commitment.

## Work and memory

Jobs advance in turns of 1–64 units. A unit is a fixed-width arithmetic step,
an exponent bit, an entropy draw or a bounded roster index step. Allocation limits
account for retained capacities, including spare slots and simultaneous inputs
and results. Failure or cancellation erases job-owned secrets and untaken
results; borrowed inputs remain the caller's responsibility.
