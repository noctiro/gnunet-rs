# GNUnet NAT tests and commands

`gnunet-nat-test-host` provides caller-driven reachability tests and the shared
implementation of `gnunet-nat` and `gnunet-nat-auto` on Linux, macOS, FreeBSD and
Windows. It uses the official NAT registration, autoconfiguration and test
messages through the shared CLIENT and Resolver adapters.

## Test interface

`Test::start(instance, sources, request, limits)` binds the challenge listener
before registering its endpoint. `Test::from_configuration` reads the selected
section's `PORT` and protocol and freezes the NAT and test-server endpoints
together. Drive `Test::poll` or `drive` and the process Resolver in an I/O-enabled
Tokio runtime. Construction alone does not establish reachability.

Each IPv4 address addition starts one dedicated connection for the official
16-byte `NAT_TEST` request. The test selects and validates its test-server
endpoint once before binding. Connection failures may retry within the original
deadline until a stream attaches. A failed write closes that submission, reports
`Progress::TargetFailed` and preserves the number of bytes already written.
The request is never sent again on another stream. IPv6 registration hints do
not start a probe. An advertised zero port in a TCP or UDP test uses the bound
local port as its target.

A received result requires a complete local request write, a matching two-byte
challenge, the original live registration epoch and address allocation, and
input from the original listener or reversal callback. TCP retains partial
reads and accepts new connections when a read slot is free. UDP rejects
oversized challenge payloads. Registration, writes and
challenge reads take turns so that ready input cannot starve writes. Removing
an address closes its pending connection and retires its challenge. A bounded
receipt remains in the original test, and the challenge is never reused within
that test. The challenge and ICMP reversal are unauthenticated:
`Observation` describes a network-path observation, never a peer identity.

`Outcome` distinguishes received, timeout, cancellation and failure. Canonical
clock failure remains a failure even when its cause is `Deadline`. Original
canonical and monotonic deadlines never renew. Dropping a borrowed drive future
retains partial progress; cancellation or dropping the owner closes its original
connections, streams and listeners without retracting remote effects.

## Reversal tests

For `PORT = 0`, the caller binds an ephemeral TCP/UDP endpoint and registers its
wildcard address. Only the original NAT reversal callback can complete this test;
ordinary challenge traffic cannot become an ICMP traversal result.

The reversal request puts a nonzero challenge in the official field the
helper uses as a port. The
[implementation status](../../IMPLEMENTATION_STATUS.md#known-limits) tracks
the upstream C caller constraint.

## Commands and configuration

The optional `program` feature supplies `cli::scheduled` with one PROGRAM task,
canonical clock, explicitly driven Resolver, selected Logger and original native
stop source. Entries capture `ClientStartup` before other native resources.
Action owners are dropped before Resolver disconnect; cancellation, scheduling,
disconnect and diagnostic failures remain independently reportable.

- `gnunet-nat` accepts `--in/-i`, `--remote/-r`, `--section/-S`, `--stun/-s`,
  `--probe-stun/-P`, `--tcp/-t`, `--udp/-u` and `--watch/-W`. The STUN modes
  use the bound UDP socket. `--stun` forwards incoming STUN packets, while
  `--probe-stun` sends requests and forwards matching current-epoch responses.
  Reversal intent is one-shot;
  reconnect does not replay it. Monitoring uses explicit fresh registration
  leases and preserves every queued write's original bounds.
- `gnunet-nat-auto` accepts `--auto/-a`, `--section/-S`, `--tcp/-t`, `--udp/-u`
  and `--write/-w`. It prints actual status/type and proposed configuration.
  When both `--auto` and `--section` are selected, failure of one action does
  not cancel the other. The command reports failures from either action.
  `--write` publishes only a successful proposal's NAT values through the shared
  configuration writer. A proposal does not establish connectivity or reconfigure
  a running service.

Both commands accept shared PROGRAM options. TCP and UDP are mutually exclusive.
Missing actions and unexpected completion are errors. Process exit zero and the
PROGRAM result are distinct. See the [command](../../apps/gnunet-nat/README.md)
and [autoconfiguration](../../apps/gnunet-nat-auto/README.md) examples.

`[nat-rust]` keys `TEST_TIMEOUT`, `SEND_TIMEOUT`, `SESSION_LIFETIME` and
`STUN_REQUEST_TIMEOUT` bound work; durations must be finite and nonzero.
`--probe-stun` requires `[nat] STUN_SERVERS`; `STUN_FREQUENCY` sets its interval.
Native sockets use exclusive binding and suppress UDP connection-reset receives
on Windows. Unix TCP listeners enable address reuse for restart.

## Related interfaces

The SDK exports `clients::nat_test` separately from registration and query API
`clients::nat`. Primitive test/client builds do not require IGD providers or HTTP.
Full services select the [NAT provider feature](../nat-std/README.md).
The independent [burst utility](../nat-burst-std/README.md) supplies port scanning.
Runtime and interoperability qualification is tracked in the central
[implementation status](../../IMPLEMENTATION_STATUS.md).
