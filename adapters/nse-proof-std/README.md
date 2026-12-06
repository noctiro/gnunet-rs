# NSE proof storage

`gnunet-nse-proof-host` owns GNUnet's eight-byte NSE proof file. The
[NSE service](../nse-std/README.md) and [offline miner](../../apps/gnunet-scrypt/README.md)
share this adapter. It uses synchronous native filesystem operations.

## Opening and committing

`Store::open` takes the selected proof path, holds its original directory and
acquires a persistent private writer lock. `loaded` returns the exact bytes
and distinguishes an absent file from eight zero bytes. The store rejects
non-regular and incorrectly sized proofs. The caller verifies the proof against
the relevant identity.

`Store::commit` stages the eight bytes privately, synchronizes the file,
publishes the original object and verifies its exact readback. Early cleanup
targets only the stage created by that commit and reports its own failure.
`Store::directory_sync` reports the
[native naming barrier](../native-std/API.md#anchored-filesystem-operations)
separately from successful publication and file synchronization.

## Recovery and ownership

After uncertain publication, `Store::recover` verifies the original written
file while retaining its handle and expected bytes. Another object with equal
bytes cannot settle the write. Further reads and commits remain fenced until
recovery succeeds. The caller must exclude hostile namespace changes and
uncooperative writers, including C processes that do not honor the Rust lock.
