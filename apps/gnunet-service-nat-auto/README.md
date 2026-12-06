# gnunet-service-nat-auto

The GNUnet NAT autoconfiguration service reads a serialized configuration and
returns a proposed diff. The Rust distribution includes an IGD backend, so the
service proposes `[NAT] ENABLE_UPNP = YES` when that value differs. The
response leaves the NAT type unclassified. Applying the proposal belongs to the
[client](../gnunet-nat-auto/); installing mappings belongs to the
[NAT service](../gnunet-service-nat/).

## Configuration and use

```sh
gnunet-service-nat-auto -c gnunet.conf
```

`[nat-auto]` selects listeners, access rules and the service account.
`[nat-rust]` bounds clients, frames, queues and timeouts. Each connection can
submit successive requests; the first-input timeout starts again after each
complete reply. Malformed requests close only the sending connection.

The [shared foreground](../../adapters/nat-std/README.md#native-process-composition)
owns inherited listeners, parent control and shutdown. The proposer uses neither
a Resolver nor traversal helpers.
