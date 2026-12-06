# GNUnet session cryptography

This `no_std` crate implements the session primitives used by GNUnet v0.29.1.
Callers provide entropy, keys and buffers. The protocol service owns peer
admission, sequence allocation, replay checks and rekeying.

## Cargo features

The default build has no algorithms or normal dependencies. Select the features
your protocol uses; for example, PILS enables only `exchange`.

| Feature | Public operations | Includes |
| --- | --- | --- |
| `kdf` | Standard HKDF-SHA256 extract/expand and erased PRK | [Shared hash and key derivation](../gnunet-hash/README.md) |
| `exchange` | Raw and hashed X25519, Edwards conversion, DHKEM 0x0020 | `kdf` |
| `elligator` | Elligator2 representative mapping and DHKEM 0x0022 | `exchange` |
| `aead` | Detached ChaCha20-Poly1305 and XChaCha20-Poly1305 | |
| `gcm` | AES-256-GCM with a 12-byte nonce and 16-byte tag | |
| `transcript` | Incremental SHA-512 and HMAC-SHA512 | Shared hash primitives |
| `hpke` | X25519 Base/PSK contexts and one-shot operations | `exchange`, `aead` |
| `cake` | CORE traffic secrets, sequence protection and record keys | `kdf`, `transcript`, `aead` |
| `tcp` | TCP communicator AES-CTR stream and HMAC ratchet | `kdf` |
| `udp` | UDP communicator key schedule and authenticated datagrams | `kdf`, `gcm` |

Combining `hpke` with `elligator` adds the representative-based setup API.
Both AEAD families use the same borrowed `aead::Payload` type. The
[algorithm and label mapping](UPSTREAM.md), [HPKE context contract](HPKE.md)
and [UDP/GCM contract](GCM.md) describe their wire formats.

## Buffer and key ownership

Secret keys, DH values, PRKs, MAC pads and stream states have erased owners.
Private-key serialization transfers erasure responsibility to the caller.
AEAD opens authenticate before releasing plaintext. Authentication failure erases
the destination range; a capacity error leaves it unchanged. In-place and
separate input/output layouts use the same interface. IETF ChaCha reserves
counter zero for the authenticator, and HKDF-SHA256 limits output to 8,160 bytes.

CAKE record methods use the official empty AAD; lower-level AEAD methods take
explicit AAD. An authenticated sequence still requires replay admission by the
[CORE engine](../gnunet-core/README.md). [Backend erasure](DEPENDENCIES.md)
describes the boundary between explicit Rust owners and dependency internals.

## Verification

Run the RFC and protocol vectors with the same features as the caller:

```sh
cargo test --locked -p gnunet-session-crypto --features exchange
cargo test --locked -p gnunet-session-crypto --all-features
```

The three ignored comparisons require a fresh official C build. From this
crate directory, run the utility comparison with Python 3.9+, cached Cargo
dependencies and the [pinned Rust toolchain](../../rust-toolchain.toml)
with the `thumbv6m-none-eabi` and `thumbv7em-none-eabi` targets installed:

```sh
python3 tools/compare.py \
  --repository /absolute/gnunet-rs \
  --source /absolute/gnunet-v0.29.1 \
  --reference /absolute/normal-build/build-result.json \
  --deps-prefix /absolute/dependencies/prefix \
  --output /absolute/fresh-proof-output
```

[HPKE](tools/hpke_verify.py) and [UDP/GCM](tools/gcm_verify.py) use the same
arguments. Each verifier builds a candidate with all features in the output directory,
compares its declared dependencies/features with the production manifest, and
checks the named Rust/C comparisons and their negative controls. The checks
exercise official utility functions and communicator crypto routines; service
lifecycle acceptance belongs to the owning service.

The utility comparison also writes `inventory/consumers.json`, listing the
upstream C call sites for declarations in the pinned public crypto header.
