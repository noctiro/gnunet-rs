# gnunet-pils

Observe the public local peer identity from GNUnet PILS on Linux, macOS, FreeBSD
and Windows.

## Configuration and examples

The command uses the public PILS client. The selected configuration supplies
`[pils] UNIXPATH` or its TCP endpoint; `--pils-socket PATH` selects a local
endpoint explicitly.

```sh
gnunet-pils -c gnunet.conf --once
gnunet-pils -c gnunet.conf --duration-ms 60000
```

`--once/-1` prints one verified 52-character identity and exits after flushing.
Without `--once`, the command prints each observation until stopped. Pass
`--duration-ms` to limit the observation window. Standard
PROGRAM options select logging, help and version. See the
[shared command reference](../../adapters/peer-tools-std/README.md) for endpoint
overrides and explicit signature profiles.

## Ownership and results

The command reads public service announcements without loading a private key.
A connection alone produces no output. Stopping the monitor between updates
succeeds; stopping `--once` before the identity is printed fails. Stdout and
cleanup failures also affect the exit code.
