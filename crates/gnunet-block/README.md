# BLOCK

`no_std` block validation, key extraction, reply classification and group
handling for the GNUnet BLOCK library and its installed plugins. The public
facade exposes it as `gnunet::block`.

## Public interfaces

`plugins::Context` selects builtin plugins.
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

REV verification requires `pow::MEMORY_BLOCKS` caller-owned aligned Argon2 blocks,
using 1 MiB of work memory. Callers can lend a fixed slice or supply it on demand
after the signature and nonce order are checked. `pow` re-exports the shared
`gnunet_crypto::pow` implementation. Production dependencies are the workspace types,
cryptography and HELLO crates. Dependency versions and features are maintained
in the Cargo manifests and lockfiles.

## Reference and tests

[Design](DESIGN.md) documents wire behavior, resource contracts and reference
quirks. [inventory.json](inventory.json) maps the selected reference interfaces.
The [tool guide](tools/README.md) covers isolated C builds and comparisons.

Run package checks from the repository root:

```sh
cargo test -p gnunet-block --locked
cargo clippy -p gnunet-block --all-targets --all-features --locked -- -D warnings
```
