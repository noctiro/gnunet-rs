# gnunet-service-nat

Runs the official address registration and reversal protocol. See the
[NAT host](../../adapters/nat-std/README.md#native-process-composition) for
process startup and provider ownership.

## Configuration and use

```sh
gnunet-service-nat -c gnunet.conf
```

Use `gnunet-nat-server -c gnunet.conf` to serve NAT test challenges.

The service section selects listeners, ACLs and `USERNAME`. `[nat]` selects
discovery and traversal providers; `[nat-rust]` sets resource and timeout
limits. Explicit Unix UID/GID checks require Unix.

## Readiness and cleanup

`READY` confirms local listener startup. ICMP traversal requires separately
installed helpers with the necessary privileges. Shutdown reports unresolved
mapping or helper cleanup.
