# GNUnet public peer commands

The base adapter runs `gnunet-pils` over the public PILS client. The `hello`
feature adds `gnunet-hello` and its PEERSTORE client. Each operation opens
one service connection.

| Command | Service | Result |
| --- | --- | --- |
| `gnunet-pils` | PILS | Print each verified 52-character peer identity, including metadata refreshes. `--once` (`-1`) exits after the first line is flushed. |
| `gnunet-hello --export-hello` (`-e`) | PILS | Print the current signed HELLO URL. `--binary` (`-b`) writes its HELLO_URI frame. |
| `gnunet-hello --import-hello` (`-i`) | PEERSTORE | Read a HELLO URL or frame from stdin. Print `HELLO imported.` after a successful store or a verified newer record. |
| `gnunet-hello --dump-hellos` (`-D`) | PEERSTORE | List valid HELLOs until ITERATE_END, including each peer, expiration and addresses. |

HELLO requires exactly one action. Export with `--expiration TIME` (`-E`)
re-signs the observed address set through PILS. The result must match the
signing request and the original connection's active identity. Import compares
the peer's current record before issuing a replacement.

## Configuration and examples

```sh
gnunet-pils -c gnunet.conf --once
gnunet-hello -c gnunet.conf --export-hello --binary > hello.bin
gnunet-hello -c gnunet.conf --import-hello < hello.bin
```

PILS operations use `[pils]` or an explicit `--pils-socket PATH`. HELLO import
and enumeration use `[peerstore]` or `--peerstore-socket PATH`. These local
overrides use AF_UNIX on Linux, macOS, FreeBSD and Windows. Both commands
use public announcements and require no private key file.

The default signature profile follows `[PILS] PROFILE` (`reference029` when
absent). `--profile reference029|reference-0.29.1|deterministic` overrides
it for the selected endpoint. See the [HELLO codec](../../crates/gnunet-hello/)
for the address coverage of each signature profile.

## Ownership and limits

`run(tool, startup)` consumes the executable's fresh-process `ClientStartup`.
One PROGRAM task drives its client, Resolver and stop signal. On cancellation
it retires the client before disconnecting the Resolver. Output succeeds only
after stdout flushes. Continuous identity observation may stop between lines;
canceling before the requested single result completes fails. Canceling an
import cannot retract a submitted store.

`--duration-ms` accepts 1–86400000 and sets one deadline for the entire action.
Without it, each command waits for its service result or a stop signal.
Synchronous stdio can return after the deadline. `--io-slice-bytes` accepts
1–65535. PILS permits two pending requests; PEERSTORE permits four and bounds
its source and output storage to 256 KiB each. HELLO parsing accepts at most
1024 addresses and 65423 address bytes; binary frames are limited to 65535 bytes.
