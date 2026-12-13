# Compare singleton SecretSharing

Build the official reference with `--with-secretsharing-caller` or `--with-all`.
From a clean Linux checkout, run the official public API caller against the
Rust SecretSharing service:

```sh
cargo build --locked -p gnunet-service-secretsharing
python3 -B tools/reference/secretsharing_singleton.py \
  --reference "$gnunet_ref/build/build-result.json" --expect-origin pinned \
  --rust-service target/debug/gnunet-service-secretsharing \
  --output target/reference-daemons/secretsharing-singleton-pinned
```

Use a new output directory and `--expect-origin published` for the signed GNU
package. The runner uses a private Unix socket with cooperative decryption
disabled. It checks two independent sessions on the same configured peer key:
one with an empty roster and one explicitly naming the local peer. Both callers
must complete normally, and the service must stop and remove its socket.

## Standalone caller

[`build_secretsharing_singleton_client.py`](build_secretsharing_singleton_client.py)
links `ss_singleton_client.c` against the unchanged official SecretSharing and
util libraries. With the SECRETSHARING service running, invoke its compiled
binary with either roster mode:

```
/ABS/ss_singleton_client -c /ABS/node.conf -L ERROR empty START_US DEADLINE_US
/ABS/ss_singleton_client -c /ABS/node.conf -L ERROR explicit START_US DEADLINE_US
```

## Input and callback contract

The caller reads its identity from `[PEER] PRIVATE_KEY`. Supply absolute
decimal GNUnet microsecond timestamps shared by both requests. Set the start
before the deadline and the deadline no more than 60 seconds ahead. Keep an
external process deadline in addition to the caller's 60-second alarm.

Generation must return the expected peer and key in a 426-byte share with one
participant, threshold one and both indices zero. The pinned C API supplies
an incorrect `ready_peers` pointer; the caller checks the roster using public
`share_write`. It then encrypts a 128-byte group element and decrypts it with
that share, matching every plaintext byte. The trace contains public events
and identity only.

Success requires exactly one `OPEN`, `GENERATED`, `ENCRYPTED`, `DECRYPTED` and
`END passed=yes generated=yes encrypted=yes decrypted=yes reason=complete`, plus
exit status zero. The comparison covers the C client to Rust service direction
and the singleton generation and decryption operations. Multiparty DKG and FAIR
have a separate [implementation gap](../../IMPLEMENTATION_STATUS.md#secret-sharing).
