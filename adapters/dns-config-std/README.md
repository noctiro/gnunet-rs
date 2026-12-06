# DNS interception policy

The DNS daemon, Apple DNS provider and macOS containing app share resource bounds
through this crate. The host owns listeners, flow tables and relay buffers.

## Interfaces

The base library defines client and gateway limits. The `configuration` feature
reads the official DNS section and the local resource keys documented in the
[service configuration](../../apps/gnunet-service-dns/README.md).
On macOS, iOS, iPadOS and visionOS, `apple-provider` adds the UDP batch and TCP
relay policy checked against the Apple binding's limits.

`Common::for_daemon` selects the desktop socket policy. Where the DNS Proxy
provider is supported, `Provider::load` reads bundle defaults plus the explicit
configuration file and returns the snapshot and its validated settings. The
containing app calls it before requesting activation; the extension calls it
again under its own identity before creating listeners or allocating flow storage.

## Apple provider settings

Configure `[dns]` listeners and numeric `DNS_EXIT` as in the
[DNS service](../../apps/gnunet-service-dns/README.md#configuration-and-startup).
Omit `[dns] USERNAME`; the operating system supplies the provider identity.
Set `[statistics] DISABLE = YES` if the deployment has no STATISTICS service.

| `[dns-rust]` setting | Default | Meaning |
| --- | --- | --- |
| `NATIVE_FLOWS` | `32` | UDP flows, including those still closing. |
| `NATIVE_BATCH_DATAGRAMS` | `16` | Copied datagrams per UDP read. |
| `NATIVE_BATCH_BYTES` | `128 KiB` | Retained DNS allocation per UDP read. |
| `NATIVE_OPEN_TIMEOUT` | `5 s` | UDP flow opening, TCP flow and upstream opening, and each upstream UDP readiness interval. |
| `NATIVE_UPSTREAM_SEND_TIMEOUT` | `30 s` | Deadline for a submitted upstream UDP send. |
| `NATIVE_MULTICAST_RELAY` | `NO` | Relay port 53 UDP multicast on its original interface. |
| `NATIVE_TCP_FLOWS` | `32` | TCP relays, including those still closing. |
| `NATIVE_TCP_CHUNK_BYTES` | `64 KiB` | Transfer chunk in either direction. The [native TCP read](../apple-dns-proxy/README.md#tcp-operations-and-upstreams) can deliver up to 1 MiB at once. |
| `NATIVE_TCP_WRITE_TIMEOUT` | `30 s` | Write and half-close deadline. |
| `NATIVE_TCP_IDLE_TIMEOUT` | `5 min` | Interval without observed TCP bytes or EOF. |
| `APPLE_SITE_LOCAL_TCP_INTERFACE` | Unset | Default interface name (for example `utun3`) for an unbound `fec0::/10` TCP flow with no native interface or explicit scope. See [route selection](../apple-dns-proxy/README.md#flow-availability-and-endpoints). |
| `LOGLEVEL`, `LOGFILE` | `MESSAGE`, stderr | Use `DEBUG` for site-local TCP route diagnostics. An explicit file must be writable by the extension. |

`DNS_BYTES` has the same 65519-byte UDP IPC ceiling as the standalone service.
The TCP relay and optional multicast exchange are outside the UDP PRE/POST
pipeline. Multicast returns the first matching answer from its unicast sender
and uses `REQUEST_HARD_LIFETIME` from the original read. Port 5353 mDNS is
outside this relay profile; see [native backends](../dns-service-std/NATIVE_BACKENDS.md#apple-provider-path).
