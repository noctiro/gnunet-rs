# DHT commands

`gnunet-dht-get`, `gnunet-dht-put`, `gnunet-dht-monitor` and
`gnunet-dht-hello` use the configured official DHT IPC endpoint. Their shared
PROGRAM lifecycle owns configuration, clock, Resolver and cancellation on Linux,
macOS, FreeBSD and Windows. These commands connect to an existing DHT service.

## Package boundaries

This package builds PUT and MONITOR. [GET](../gnunet-dht-get/) also loads
the initial peer identity and verifies recorded routes.
[HELLO](../gnunet-dht-hello/) enables signed URL offers in the native client.
All four depend on the [shared command runtime](../../adapters/dht-command-std/README.md).

## Configuration and options

The `[dht]` endpoint uses the shared [client configuration](../../adapters/client-std/README.md).
Standard `-c`, `-L`, `-l`, `-h` and `-v` apply. Key, replication, route, block type,
GET timeout and PUT expiration options follow GNUnet v0.29.1.

```sh
gnunet-dht-put -k example -d value -T '10 s'
gnunet-dht-get -k example -T '10 s'
gnunet-dht-monitor -T '10 s'
gnunet-dht-hello -T '10 s'
```

GET and MONITOR default to a 60-second wait. PUT waits for the local write
unless `-T` sets a deadline. Its one-hour default record lifetime starts when
the command accepts the request; waiting for the service does not extend it.
`-K` decodes a printed key after Unicode uppercase conversion and canonical
decomposition; the result must contain 103 Base32 digits. Without `-K`, GET
and PUT hash the original key bytes with SHA-512. Empty PUT data is rejected.
`-R` records routes and `-x` enables
demultiplexing. GET with `-R -V` prints four-character peer identifiers;
`!` marks the truncation boundary on the PUT path. It checks recorded hop
signatures against the initial public identity from `[PEER] PRIVATE_KEY`,
as the official CLI does. This key can differ from the active PILS identity.
The command reads an existing key once and never creates one. A missing key or
failed signature produces a warning without suppressing the result.

MONITOR observes GET, PUT and RESULT notifications with optional key and
block-type selectors. It tries Base32 first, then hashes on decode failure
unless `-K` requires a raw key. PUT and RESULT notifications include the expiration
in local calendar time, or `end of time` for an unlimited lifetime.

HELLO without arguments obtains a public HELLO URL or its explicit absence.
One positional URL offers it using the existing signature/expiry checker;
v0.29.1 does not authenticate HELLO addresses. The default wait is unlimited;
`-T` supplies a finite bound.

## Completion and recovery

PUT and HELLO offers complete only after their original local MQ frame is fully
written. PUT has no official service, replication or durability acknowledgement.
The daemon rejects a local PUT requesting more than 16 replicas before
caching or forwarding it; the submitting command can still exit successfully.
MQ loss may restore observations but never replays an issued PUT or offered URL.
Stopping a pending PUT or HELLO command before completion returns a failure.
Native stops, parent control, clock changes, Resolver failure and timeout use
the same cleanup path.

## Output ownership

GET and MONITOR retain one bounded result before admitting another delivery.
A capacity-one native byte writer preserves arbitrary TEST payload bytes on all
platforms. Only actual native completions advance its cursor. Stops and expiry
end output admission; cleanup retains any submitted write and observes transfer,
flush and close under one three-second bound. A pending write is never reported
as canceled, and independent output-retirement failures fail the command.
