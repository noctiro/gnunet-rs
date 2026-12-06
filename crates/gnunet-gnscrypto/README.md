# GNS signed and encrypted record blocks

This `no_std` crate implements GNUnet PKEY and EDKEY record blocks. The default
API decodes signed ciphertext, normalizes labels, derives DHT queries and
verifies signatures with public keys. [NAMECACHE](../gnunet-namecache/README.md)
uses this API to cache opaque blocks. Resolvers and publishers select `payload`
to open or seal records. See the [reference profile](UPSTREAM.md) for the wire
algorithms, Unicode data and C interoperability oracle.

## Verification and ownership

`Block::decode` checks the framing. `Block::verify_signature` checks the
signature against the key carried in the block. `Authority` takes the original
zone and normalized label; `prepare` derives the expected signer once for both
`query` and `verify_signature`. This last check binds the signature to the
requested name without deriving decryption keys.

`Label::normalize` uses caller storage; `LabelArray` stores the result inline.
The `alloc` feature adds an owned `LabelBuf`. Independently, `shared-frame`
adds `OwnedSignedFrame` and `SignedFrame` to retain the exact bytes that passed
a signature check, including across IPC boundaries.

## Opening and publication

With `payload`, `verify_for` and `PreparedAuthority::verify` return a
`VerifiedBlock` bound to the expected zone and label. `open_at` checks expiry
against the caller's UTC, decrypts into caller storage and validates the
record encoding before exposing records. `ZoneSecret` seals public record
blocks for DHT or complete authoritative sets for the local NAMECACHE.

`OpenedRecords::iter` filters in wire order without allocation. With `alloc`, a
resolver can reuse `SelectionScratch` to build an exact primary-type index when
the compact lookup is ambiguous. It indexes only type numbers and clears them
after the selection callback returns.

`prepare_publication_at` applies the NAMESTORE record-set constraints. The
block lifetime is the maximum expiry for each type, then the minimum across
types (RFC 9498 §6.3). Before sealing, the publisher must durably reserve an
expiry that preserves nonce uniqueness for that zone and label.

## Checks

```sh
cargo test --locked -p gnunet-gnscrypto --no-default-features --test verification
cargo test --locked -p gnunet-gnscrypto --all-features
cargo check --locked -p gnunet-gnscrypto --features payload --target thumbv6m-none-eabi
```
