# GNS host-name lookup and GNU libc NSS

On Unix, `nss_gns::lookup(name, family, limits)` resolves IPv4 or IPv6
addresses through the [GNS lookup API](../gns-api-std/README.md). It uses
the configured GNS and IDENTITY IPC clients and a shared Resolver. Linux with
GNU libc also exposes the lookup through NSS. Non-Unix builds have no API or
normal dependencies from this adapter.

## Loader artifact and administrator configuration

On GNU Linux, the [node package](../../tools/xtask/node/README.md#peer-connections-and-platform-components)
stages one shared library under three loader names. A standalone Cargo build
produces `libnss_gns.so` with SONAME `libnss_gns.so.2`; install it in the
system NSS library directory under the first name below, with aliases for the
other two.

| nsswitch source | Loader name | Forward lookup family |
| --- | --- | --- |
| `gns` | `libnss_gns.so.2` | IPv4 or IPv6; defaults to IPv4 |
| `gns4` | `libnss_gns4.so.2` | IPv4 only |
| `gns6` | `libnss_gns6.so.2` | IPv6 only |

For example, `hosts: files gns dns` in `/etc/nsswitch.conf` tries local
files, GNS and then DNS under the system's NSS action policy. All three sources
export `gethostbyname_r`, `gethostbyname2_r` and `gethostbyaddr_r` with their
respective `_nss_<source>_` prefixes. Reverse lookup returns `UNAVAIL`.

## Results and buffer ownership

The Rust API returns a `Completion` with the lookup outcome and a separate
report of query and cleanup errors. GNU NSS maps these outcomes as follows:

| Lookup result | NSS status |
| --- | --- |
| Matching A or AAAA addresses | `SUCCESS` |
| GNS answered without an address in the requested family | `NOTFOUND` |
| IDENTITY could not match the suffix, or a service failed | `UNAVAIL` |
| Worker capacity exhausted, or caller buffer too small | `TRYAGAIN` |

The caller's buffer owns the original name, address bytes and aligned pointer
tables in `hostent`. If they do not fit, the adapter returns `ERANGE` before
writing a partial result. Query names never go to host DNS. Only the configured
GNS and IDENTITY TCP endpoint names can use the OS resolver for bootstrap. A
thread-local guard rejects recursive NSS lookups on that path. The endpoint
list preserves address order, scope and flow information and accepts up to 32
entries or 1024 bytes of native addresses, whichever limit is reached first.

## Call lifetime and limits

Each admitted call starts a worker with a 512 KiB stack. The worker reads
its configuration and runs one current-thread Tokio runtime. The process admits at most 16
workers per loaded library. The default query accepts a name of at most 1024
bytes and returns up to 16 addresses. Root and callers with differing real and
effective user or group IDs bypass lookup.

One five-second default deadline covers setup, endpoint selection and lookup.
Configuration reads and OS hostname resolution are synchronous and can return
late; an expired call cannot start another connection. The worker closes its
clients and Resolver, drops its runtime and joins before the call returns.
The adapter is not async-signal-safe after a multithreaded fork.
