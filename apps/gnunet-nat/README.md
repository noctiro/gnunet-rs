# gnunet-nat

Monitor official GNUnet NAT registration, STUN observations and reversal callbacks
using the native [NAT client](../../adapters/nat-test-std/README.md). The same
command implementation supports Linux, macOS, FreeBSD and Windows.

## Configuration and examples

The selected configuration supplies `[nat] UNIXPATH` or its TCP service endpoint.
The section named by `--section` identifies the adapter registration.

```sh
gnunet-nat -c gnunet.conf --section transport-udp --in 127.0.0.1:2086 --udp
gnunet-nat -c gnunet.conf --section transport-udp --in 127.0.0.1:2086 --udp --stun
```

Use `--remote` for one reversal request and `--watch` to log reversal callbacks.
Choose exactly one of `--tcp` and `--udp`. Without `--in`, choosing a
transport alone exits successfully without registering. With UDP, `--stun` only receives
and forwards STUN packets; `--probe-stun` sends probes to the endpoints in
`[nat] STUN_SERVERS` and forwards only matching responses. Shared PROGRAM options
select configuration, logging, help and version output. See the linked
[NAT command reference](../../adapters/nat-test-std/README.md#commands-and-configuration)
for lifetime and STUN configuration.

## Results and cancellation

The monitor writes one line to stdout for each address callback, for example
`+ 127.0.0.1:31086 (260)` for an addition or `- 127.0.0.1:31086 (260)` for
a removal. The number is the GNUnet address class. Port zero is omitted; IPv6
addresses with a port use brackets. An advertised address is a candidate, not
proof of reachability. Reversal requests and diagnostics use the PROGRAM logger.

Before reconnecting, the monitor reports a removal for every address still held
by the old registration, newest first. A fresh registration can advertise the
same addresses again. It does not replay the original reversal request.
Stopping the monitor closes the registration without emitting removals.
