# GNUnet hashes and key derivation

`gnunet-hash` provides allocation-free SHA-256, SHA-512, HMAC and the two
key derivation functions used by GNUnet. It runs without `std`. The
[cryptography facade](../gnunet-crypto/README.md) re-exports the same API.

## Choosing a primitive

| Operation | API |
| --- | --- |
| GNUnet CRC32 checksum | `crc32_n`, used by SET and SETU to select IBF buckets |
| SHA-256 or SHA-512 | `hash256`, `hash512`; use `*_parts` for ordered slices or `Hash256State` / `Hash512State` for streaming |
| Cached SHA-256 of immutable bytes | `fingerprint::Original` borrows the bytes; `fingerprint::Buffer` retains them in reusable storage and erases them on release |
| HMAC-SHA512 | `hmac512_parts`, or a prepared `HmacSha512` for multiple messages |
| RFC 5869 HKDF-SHA256 | `hkdf256` for one derivation; `HkdfSha256::extract` and `HkdfSha256::new` for separate extract and expand steps |
| GNUnet's HMAC-SHA512 extract and HMAC-SHA256 expand | `hkdf_gnunet` |

Inputs from multiple slices are concatenated in order without separators.
Use the KDF selected by the protocol: the two extract steps produce different
keys. Each expansion starts at counter one. Requests longer than 8,160 bytes
or with overflowing context lengths return an error and clear the output.
Keyed HMAC states and intermediate digests are erased when their owners drop.
