# Official GNUnet HELLO

Allocation-free, pure Rust HELLO address sets, signing, verification, blocks,
HELLO_URI/DHT messages and `gnunet://hello/` URLs for GNUnet v0.29.1. The default
build needs no allocator. The library uses the official wire types,
[peer EdDSA](../gnunet-eddsa/README.md) for signatures and SHA-512 for address hashes.

## Inputs and verification

Callers provide byte storage, finite input/address/count limits, explicit UTC and
an explicit `SignatureProfile`. Addresses are public opaque byte URIs. Builders
sort in the C implementation's **descending** `strcmp` order and treat
addresses as a set; parser duplicates fail. Parsing does not authenticate data.

`HelloBuilder::sign` signs the exact purpose7 region using an owner-held Ed25519
key. `Hello::verify_at` checks signature, then expiration, and returns the precise
`SignatureCoverage` plus the observation time. The normal official build hashes
**SHA512(empty)** and does not bind addresses. Its result is `MetadataOnly`. `DeterministicPidDerivation` is the official conditional compilation alternative;
it hashes descending NUL-delimited addresses and yields `MetadataAndAddresses`. The verifier never tries an alternate profile after authentication failure. Neither result is a network capability or a durable future validity guarantee.

`parse_block`, `parse_message` and `parse_url` canonicalize into caller scratch
storage. Scratch may change on failure; no partially parsed value is returned. Binary message parsing follows the normal C parser by ignoring reserved/count
fields and computing the address count. Encoding emits zero reserved bits
and the true count, checks all lengths first, and leaves output unchanged on
refusal. Raw blocks support caller-bounded sizes beyond a message's 16-bit width.

With the `alloc` feature, `Workspace` checks and borrows canonical binary
addresses in one pass. For unordered binary input and URLs, it orders bounded
address records before writing each packed address once. It retains only the
reusable packed buffer, which grows according to the decoded address lengths.
Its `WorkspaceError` distinguishes input and limit refusals from allocation
failure.

`NormalizedMessage` retains a binary message's checked address set without
holding a workspace. It borrows canonical addresses from the original frame
or owns a sorted copy. `canonical_block` applies the same borrowing strategy
to raw blocks. `Scratch` presents the same parser interface over a workspace or
an allocation-free fixed slice.

## Time and encoding

All timestamps are absolute microseconds. Expiration equal to `now` is valid. `default_expiration(now)` adds the official two-day lifetime with saturation. Representation constructors preserve zero rather than consulting a hidden clock;
to reproduce C's zero-expiration builder convenience, pass
`default_expiration(now)` explicitly when the supplied expiry is zero.

URL formatting/parsing reproduces C Crockford aliases/tail bits and percent
encoding, including its unusual treatment of opaque byte sequences. C formats a
space as `+` but parses `+` literally, so textual roundtrips can change an address. Percent-decoded NUL truncates the effective C-string address body. Rust rejects
truncated percent triplets, embedded literal NUL and decimal overflow safely;
the C implementations may access freed storage or have undefined conversion
behavior on such malformed inputs. See [UPSTREAM.md](UPSTREAM.md) for all 30 API
mappings and intentionally safe differences.

## Reference checks

For the C/Rust oracle, provide the normal and conditional Meson builds from
the [pinned GNUnet checkout](../../spec/gnunet/compatibility.md#reference-versions).
The conditional build uses `-DHELLO_DETERMINISTIC_PID_DERIVATION=1` in its
Meson `c_args`.

```sh
python3 crates/gnunet-hello/tests/normal_c_oracle.py \
  --source /path/to/clean/pinned/gnunet \
  --build /path/to/normal/meson-build \
  --deterministic-build /path/to/separate/conditional/meson-build \
  --deps-prefix /path/to/dependencies \
  --output /path/to/new/proof-directory
```

With an existing pinned PILS [build receipt](../../tools/reference/README.md),
pass `--reference-receipt` in place of `--source` and `--build`. The oracle
compares address, signature, expiry and serialization behavior in both profiles.
See [upstream mapping](UPSTREAM.md) for the individual C contracts.

Rust accepts URI schemes such as `http3` under
[RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986#section-3.1).
The pinned C HELLO parser accepts only letters and plus signs and can reject
that address even though C's HTTP/3 communicator produces it.
