# AES-GCM dependency features and erasure

Enable `ghash` with default features disabled and `zeroize`. It selects
POLYVAL's `hazmat` support for field conversion and forwards `zeroize` to
the backend. The [workspace lockfile](../../Cargo.lock) records the resolved
versions and archive checksums.

The AES schedule, raw key bytes, GHASH state, counter, keystream and tag mask
have explicit zeroizing owners. In `GHash::new`, the named POLYVAL field
element is erased; the temporary conversion passed to `Polyval::new` has
no explicit erasure. The crate does not expose the backend's clone operation.
