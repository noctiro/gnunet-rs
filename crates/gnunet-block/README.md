# BLOCK

`no_std` group operations, native Bloom filters and REGEX block parsing.
Enable `plugins` for block validation, key extraction and reply classification
through the installed catalog. The facade exposes the catalog through
`gnunet::block` with `block-plugins`.

## Public interfaces

`plugins::Context` selects built-in plugins.
`callbacks::CallbackContext<P, N>` accepts typed custom plugins. Callers supply
storage, HELLO limits, operation-time UTC, native byte order and an explicit
HELLO signature profile. `GroupSizing` represents group-creation options.
HELLO validators accept the caller's fixed slice or an optional growable
[HELLO workspace](../gnunet-hello/README.md#inputs-and-verification).
With `alloc`, `Context::create_owned_group`
keeps the native nonce and mutable Bloom bits in one owned allocation that can
be borrowed for peer forwarding.

Key extraction, block validation and reply classification are separate operations.
`Reply` borrows candidate bytes and can reuse their SHA-512 for duplicate groups
that filter by content. Ungrouped replies skip content hashing.
A successfully extracted key does not establish signature validity. The normal
HELLO profile authenticates metadata only; addresses remain unauthenticated
claims.

## Memory and dependencies

The `dns` feature provides the fixed-size signed DNS exit advertisement, its
DHT lookup key and EdDSA verification. PT and the EXIT publisher use it
without loading the plugin catalog. BLOCK accepts a valid advertisement at its
exact expiration; PT requires time remaining to use it.

Enable `revocation` for proof verification without the installed catalog or
HELLO support. Verification requires `pow::MEMORY_BLOCKS` caller-owned aligned Argon2 blocks,
using 1 MiB of work memory. Callers can lend a fixed slice or supply it on demand
after the signature and nonce order are checked. `pow` re-exports the shared
`gnunet_crypto::pow` implementation. Group, Bloom and REGEX users need only
the workspace types and SHA-512. The `plugins` feature enables DNS, HELLO and revocation.

## Reference and tests

[Design](DESIGN.md) documents wire behavior, resource contracts and reference
quirks. [inventory.json](inventory.json) maps the selected reference interfaces.
The [tool guide](tools/README.md) covers isolated C builds and comparisons.

Run package checks from the repository root:

```sh
cargo test -p gnunet-block --locked
cargo test -p gnunet-block --features plugins --locked
cargo clippy -p gnunet-block --all-targets --all-features --locked -- -D warnings
```
