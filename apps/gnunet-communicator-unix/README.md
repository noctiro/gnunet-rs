# gnunet-communicator-unix

Runs the testing-only UNIX communicator on Unix. Claimed sender identities
are unauthenticated. Set `[communicator-unix] UNIXPATH` to a fresh socket path
in a private directory, then run:

```sh
gnunet-communicator-unix -c gnunet.conf
```

`[communicator-unix] MAX_QUEUE_LENGTH` bounds outstanding incoming callbacks
(default 64 in Rust; 8000 in C). Explicit values up to 65535 are supported.
`[PILS] PROFILE` selects the node's PILS profile. If set, the
`[communicator-unix-rust] PILS_PROFILE` must agree with the node's explicit
profile.

| `[communicator-unix-rust]` setting | Default |
| --- | --- |
| `MAX_QUEUES` | 256 |
| `OUTPUT_FRAMES` / `OUTPUT_BYTES` | 8 / 524280 |
| `IO_SLICE_BYTES` / `SOCKET_BUFFER_BYTES` | 65535 / 1048576 |
| `DATAGRAM_BYTES` | Native platform limit |
| `OPERATION_LIFETIME` / `STARTUP_TIMEOUT` | 30 s / 30 s |
| `QUEUE_IDLE_TIMEOUT` / `DAEMON_LIFETIME` | 5 min / 1 day |
| `ENOBUFS_RETRY` | 1 ms |

`READY` reports local registration and address writes. After a recoverable
TRANSPORT disconnect the service keeps its socket and reannounces live queues;
old work is not replayed. Shutdown closes the socket before the final
STATISTICS drain, which has a five-second limit.

Official nonpersistent counters are `# queues active`, `# bytes sent`,
`# network transmission failures` and `# transport transmission failures`.
See the [UNIX communicator host](../../adapters/unix-communicator-std/README.md)
for platform limits, queue credit and reconnect behavior.
