# AES-256-GCM and UDP datagrams

The [GNUnet v0.29.1 UDP communicator](UPSTREAM.md) uses a 32-byte AES key,
a 12-byte nonce and a 16-byte tag. The `gcm` feature implements the cipher;
`udp` adds GNUnet key derivation and datagram layouts. The
[UDP communicator engine](../gnunet-udp-communicator-core/README.md) owns
Elligator decapsulation, identity signatures, serial allocation, replay
admission, acknowledgement credits and rekeying.

## Authentication and layout

`gcm::Aes256Gcm` sets J0 to `nonce || BE32(1)` and encrypts starting at
`inc32(J0)`. GHASH covers separately padded AAD and ciphertext followed by
their big-endian 64-bit bit lengths. The data limit is 2³⁶ − 32 bytes, and
AAD is limited to ⌊(2⁶⁴ − 1) / 8⌋ bytes. The full tag is compared in constant
time before decryption. Authentication failure erases the destination range;
format, capacity and length errors leave it unchanged.

`udp::DatagramKey` derives its key, nonce and KID from the master and the
big-endian serial. Both datagram forms use empty AAD. Their clear prefixes
select the key and are outside the GCM authentication domain:

| Datagram | Wire bytes | Key selection |
| --- | --- | --- |
| Initial KX | `enc32 || tag16 || ciphertext` | Elligator encapsulation, serial zero; plaintext starts with the 104-byte UDP confirmation |
| BOX | `KID32 || tag16 || ciphertext` | Expected KID, nonzero serial and nonempty body |

The communicator verifies the initial signature binding sender, receiver,
encapsulation and time. A valid tag for a selected master alone does not
establish the peer's identity. The UDP acknowledgement marker called CMAC is
a 64-byte HKDF output on the master, distinct from the payload tag.
[GCM API](GCM_API.md) describes the buffer interfaces and
[backend ownership](DEPENDENCIES.md) describes key erasure.

## Reference checks

Run [the verifier](tools/gcm_verify.py) with the toolchain, paths and private
output layout in the [crate README](README.md#verification).
It checks the [selected NIST vectors](reference/gcm-nist-selected.json) under
the native and software POLYVAL backends. The selection covers full and partial
AAD/payload combinations; the verifier checks its checksum, the registry
archives and the enabled erasure features.

The C comparison [extracts the unchanged UDP functions and layout definitions](tools/udp_gcm_source.py)
from the pinned source and links them against the official Meson build. It
compares keys, nonces, KIDs, acknowledgement markers, tags, prefixes and
plaintext, then feeds independent Rust ciphertexts back to C. Mutated
observations must fail the named comparator. The two optimization profiles
apply to the C helper linked against the same official libraries.
