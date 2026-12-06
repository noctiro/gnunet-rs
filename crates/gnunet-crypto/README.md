# GNUnet cryptographic primitives

This `no_std` crate provides GNUnet cryptographic operations using
caller-owned storage and entropy.
For peer Ed25519 alone, depend on [gnunet-eddsa](../gnunet-eddsa/README.md);
for SHA-2, HMAC, fingerprints or key derivation, depend on
[gnunet-hash](../gnunet-hash/README.md). Both interfaces are re-exported here.

## Zone keys

The `zone-keys` feature exposes the `gns` module. It blinds zone keys and signs
purpose-prefixed messages. PKEY uses Edwards25519 ECDSA with RFC 6979/SHA-512
and big-endian signature scalars.
EDKEY uses a derived Ed25519 scalar and nonce prefix. String-based derivation
expects NFC-normalized labels. Use [gnunet-gnscrypto](../gnunet-gnscrypto/README.md)
for label normalization, complete encrypted record blocks and publication policy.

## Optional features

- `symmetric` exposes AES-256-CTR for PKEY record payloads and tag-first NaCl
  XSalsa20-Poly1305 for EDKEY payloads. Opening an EDKEY payload verifies its
  tag before returning plaintext and erases the output on a bad tag.
- `pow` exposes GNUnet's Argon2id v1.3 work primitive. It uses 1,024
  caller-supplied 1 KiB blocks, three passes, one lane and a 16-byte salt.
  Scratch is reusable and may change on error; the 64-byte result is written
  only on success.

Each operation can be selected independently. The `gnunet` facade's `crypto`
feature includes zone keys and symmetric ciphers.

Run the key/signature vectors and the encrypted record interoperability vectors:

```sh
cargo test --locked -p gnunet-crypto --features zone-keys --lib
cargo test --locked -p gnunet-gnscrypto --features payload --test conformance
```
