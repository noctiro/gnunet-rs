# gnunet-nat-auto

Query official GNUnet NAT autoconfiguration and run finite reachability tests
using the shared [NAT caller](../../adapters/nat-test-std/README.md). Linux, macOS,
FreeBSD and Windows use the same command implementation.

## Configuration and examples

Configure `[nat-auto]` for autoconfiguration and `[nat]` plus
`[gnunet-nat-server]` for tests. Services use their configured Unix or TCP endpoint.
The tested adapter section supplies its `PORT`.

```sh
gnunet-nat-auto -c gnunet.conf --auto
gnunet-nat-auto -c gnunet.conf --section transport-udp --udp
gnunet-nat-auto -c gnunet.conf --auto --write
```

`--auto` prints each proposed NAT setting as `OPTION: VALUE` on stdout.
The status, NAT type and file-write outcome use the selected MESSAGE log.
With `--auto --write`,
only changes to NAT values are written to the selected configuration. If no
file was selected, a proposal that already matches the loaded values succeeds;
a change requires a destination. With neither `--auto` nor `--section`, the command
exits without contacting a service.

Tests require exactly one of `--tcp` or `--udp`; `PORT = 0` selects reversal testing. With both
transports selected, `--auto` runs only the proposal; without `--auto`, the
conflicting selectors are an error.

Shared PROGRAM options select configuration, logging, help and version output.
See the [NAT caller reference](../../adapters/nat-test-std/README.md) for limits,
challenge semantics and reversal constraints.

## Results and cancellation

A successful reachability test prints `NAT test result: Operation Successful`
on stdout in the C locale. It requires the original matching network-path
observation, which remains unauthenticated.
Cancellation closes the original query/test owners before Resolver disconnect.
Action, cleanup and selected-Logger failures remain visible in the exit result.
