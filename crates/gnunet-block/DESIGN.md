# BLOCK dispatch and wire contracts

## Plugin selection and ownership

`Context` borrows an ordered slice of built-in plugins; the first plugin that
supports the requested block type handles it. The [reference inventory](inventory.json)
lists the nine plugins installed by the upstream Meson build. Rust also implements
the upstream contrib types `SET_TEST` and `CONSENSUS_ELEMENT`; callers select them
through the same registry. Registering REVOCATION requires both the configured
work difficulty and epoch duration.

`CallbackContext` owns its plugin objects. A custom group can borrow its plugin,
creation arguments and input storage; a built-in Bloom group copies imported
bits. Merging consumes the right group even if the callback rejects the merge
or returns an error. If the left group has no merge callback, the operation
returns the right group to the caller.

## Validation and reply classification

Key extraction, block validation and reply classification are separate operations.
An absent handler returns `SysErr` for key, query or block checks and
`Unsupported` for replies. Key output distinguishes an untouched destination
from an explicitly written zero hash. Reply classification generally assumes
the caller already validated the block; DHT HELLO parses and verifies it with
the caller's signature profile and UTC clock.

- GNS verifies the advertised extent; duplicate detection hashes all supplied
  bytes, including trailing bytes. An unknown key type leaves key output
  untouched. A signed payload exceeding the C helper's 16-bit limit returns
  `Error::TooLarge`.
- REGEX derives the key from the proof in the block prefix. Edge traversal
  checks token lengths and destination indices before accessing them. A reply
  with an out-of-range destination or mismatched query key returns `Error::Malformed`.
- A CONSENSUS element starts with a big-endian 16-bit nested type and a marker
  byte. A nonzero marker or zero type terminates validation. Otherwise the
  same registry dispatches the body, retaining the query and group but dropping
  the outer content hash. Validation allows at most 32 nested wrappers.

## Duplicate groups

The serialized Bloom filter is a four-byte native-endian nonce followed by
the bits. A short nonce fails before modifying storage. A mismatched bit-array
length preserves the nonce and clears the filter. Each lookup hashes the
64-byte key and native nonce together with SHA-512. Successive big-endian
32-bit words select bit positions modulo the filter size in bits, least
significant bit first within each byte. After 16 words the previous digest
is hashed again. An absent group never reports a duplicate; a group with
zero bytes or zero rounds always does.

## Revocation work

The 372-byte proof contains a timestamp, an informational TTL, 32 strictly
increasing big-endian 64-bit nonces, a 36-byte typed public key and a 64-byte
signature. Verification checks the nonce order and signature before requesting
1 MiB of reusable caller-owned scratch. Each step hashes one nonce, the timestamp
and the typed key with Argon2id and the salt `GnsRevocationPow`. The average
leading-zero score, configured difficulty, epoch duration and UTC clock determine
validity. Dropping the verifier releases its progress; scratch remains with the
caller.
