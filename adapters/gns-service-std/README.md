# GNS service host

Drives the GNS resolver core, explicit dependency providers and official type500/501 service IPC. DNS validation, provider failures and client output remain separate contracts.

## Interfaces

| Boundary | Reference |
| --- | --- |
| Dependency providers | [Contract](API.md#dependency-providers) |
| Auxiliary dependencies | [Contract](API.md#ordinary-auxiliary-dependencies) |
| Service frontend | [Contract](API.md#official-ipc-frontend-and-service-owner) |

## Configuration and integration

The [service guide](../../apps/gnunet-service-gns/README.md) describes standalone
deployment and configuration. The host's `startup` module owns the standalone
service loop and closes its Resolver broker after local work retires. The caller
provides listeners, a clock, DNS socket policy and process control. See the
[API reference](API.md) for the lower-level owners and their limits.

`startup::run_embedded` drives the same service with a private listener, four
local dependency endpoints, a managed expiry checkpoint and application DNS
policy. A new raw DNS operation reads the latest application bootstrap it needs;
an empty snapshot disables bootstrap without selecting a host DNS source.

## API documentation

```sh
cargo doc -p gnunet-gns-service-host --no-deps --open
```
