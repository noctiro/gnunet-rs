# System DNS backend

`gnunet-system-dns` resolves GNUnet RESOLVER questions using the operating
system's name service. The [Resolver host](../resolver-std/README.md) selects
this package with its `system-dns` feature.

## Platform backends

| Platform | Provider | Process-wide limit |
| --- | --- | --- |
| Linux and FreeBSD | NSS in a child process ([Linux](https://man7.org/linux/man-pages/man3/getaddrinfo.3.html), [FreeBSD](https://man.freebsd.org/cgi/man.cgi?query=getaddrinfo&sektion=3)) | 16 workers |
| macOS | [DNS-SD](https://developer.apple.com/documentation/dnssd/dnsservicequeryrecord(_:_:_:_:_:_:_:_:)) callbacks | 128 operations |
| Windows | [DNS Client](https://learn.microsoft.com/en-us/windows/win32/api/windns/nf-windns-dnsqueryex) callbacks | 128 operations |

`SystemDns::new()` selects the macOS or Windows provider. On Linux and
FreeBSD, `SystemDns::for_worker` requires a trusted absolute executable. The
executable dispatches `SYSTEM_DNS_WORKER_ARGUMENT` to `serve_system_dns_worker`
before starting its runtime. Each child handles one official RESOLVER request
on private pipes, under the parent's identity. The desktop
[`gnunet-node`](../../apps/gnunet-node/README.md) provides this entry.

## Queries and cancellation

`SystemDns::lookup` returns a future for one forward or reverse lookup.
Each native question accepts up to 32 answers; NSS reverse lookups return
at most one name. The result preserves family order and partial successes.
Addresses requiring an IPv6 scope cannot be encoded in a RESOLVER reply.
On macOS, intermediate records alone do not complete a DNS-SD lookup.

Dropping the future cancels pending operations. Capacity returns when the
child has been reaped or its native callback owner retires. The Resolver host
owns IPC delivery and lookup deadlines.
