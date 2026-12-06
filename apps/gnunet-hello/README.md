# gnunet-hello

Export, re-sign, import and enumerate public GNUnet HELLO announcements through
PILS and PEERSTORE. Linux, macOS, FreeBSD and Windows share the same command.

## Configuration and examples

Choose one action. `--export-hello` uses the configured `[pils]` endpoint;
`--import-hello` and `--dump-hellos` use `[peerstore]`.

```sh
gnunet-hello -c gnunet.conf --export-hello
gnunet-hello -c gnunet.conf --export-hello --binary > hello.bin
gnunet-hello -c gnunet.conf --import-hello < hello.bin
```

`--expiration TIME` sets the exported HELLO's lifetime and requests a new PILS
signature. Commands wait for their service result unless `--duration-ms` is set.
Standard PROGRAM options select logging, configuration, help and version.
See the [shared command reference](../../adapters/peer-tools-std/README.md)
for profiles, endpoint overrides and limits.

## Results and cancellation

Export requires the observed announcement or matching signature completion.
Import prints `HELLO imported.` after a successful STORE_RESULT or when a
verified newer record is already present. Debug logs distinguish these outcomes.
Enumeration completes at ITERATE_END. Cancellation retires original owners and
retains partial-output and cleanup failures. The listing shows the short peer
identity, expiration and addresses. Debug logs report signature coverage.
