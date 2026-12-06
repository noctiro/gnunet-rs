# GNUnet peer EdDSA

This allocation-free `no_std` library signs and verifies peer messages. Use
`EddsaPrivateKey::sign` and `EddsaPublicKey::verify` with the expected purpose
and complete signed region. Its header must declare that purpose and the exact
slice length. `sign_raw` and `verify_message` accept bytes framed by the caller.
Both use ordinary Ed25519 without an extra digest.

## Key handling

`EddsaPrivateKey` owns a 32-byte seed, erases it on drop, and accepts fresh
entropy through `gnunet_types::Entropy`. Parsing a public key or signature
retains the wire bytes. Verification checks canonical encodings and rejects
small-order points; `validate_peer` also requires a prime-order identity key.

## Reference vectors

`cargo test -p gnunet-eddsa` checks RFC 8032, an independent OpenSSL signature
over a GNUnet HELLO purpose region, malformed inputs and seed cleanup.
To reproduce the OpenSSL fixture, run
`python3 crates/gnunet-eddsa/tests/official_eddsa_oracle.py --source PATH`
with GNUnet commit `346358e26d4dcc2dc4f51bef5d52dca29c7d8165` at `PATH`.
