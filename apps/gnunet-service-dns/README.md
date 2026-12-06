# gnunet-service-dns

Runs DNS interception and official client IPC. Select a packet source below,
or use the [PF configuration](../../adapters/dns-service-std/PF.md) on macOS
and FreeBSD.

## Configuration and startup

See [SERVICE startup](../../adapters/program-std/README.md#service-startup)
for shared options. `[dns]` selects listeners, ACLs, interface addresses and
`SKIP_ROUTING_SETUP`. On Unix, `[dns-rust] HELPER_BINARY` selects an absolute
helper executable. Otherwise `gnunet-helper-dns` resolves through
`[PATHS] SUID_BINARY_PATH` or the installation's libexec directory. Windows
provider selection is described below.

Set `[dns] DNS_EXIT` to the numeric upstream resolver on port 53. The service
and Apple providers require this setting. IPv6
link-local addresses require a nonzero native zone, for example
`DNS_EXIT = fe80::53%7`. Windows sockets and the connected Apple providers
also accept an explicit legacy site zone. The service retains the original
zone for sending and response matching.

```sh
gnunet-service-dns -c node.conf
```

`READY` identifies the packet source. Starting a Unix helper does not confirm
that its interception rules are active.

## Apple DNS providers

Deploy the [macOS system extension](macos/README.md) or the
[Apple SDK app extension](../../platform/apple/README.md#dns-proxy-provider).
Both use the [shared provider settings](../../adapters/dns-config-std/README.md#apple-provider-settings).

## Linux helper routing

The default `LINUX_BACKEND=HELPER` manages routing unless `SKIP_ROUTING_SETUP`
is enabled. If routing table `53`, priority `1053` or mark `136708149` is
reserved by the deployment, put an unused set in `/etc/gnunet/dns-routing.conf`:

```ini
TABLE = 300
PRIORITY = 1053
MARK = 0x101
```

The file and its parent directories must be root-owned, without group or other
write permission or symbolic links. Set all three keys. The helper refuses an
occupied table or priority; reserve the selected mark in the firewall policy.

## Linux transparent ingress

The Linux service can accept transparent IPv4 and IPv6 UDP DNS from named
non-loopback ingress interfaces. Configure the deployment's PREROUTING
interception and local policy route for UDP destination port 53 before starting
the service. The interception rule selects `TPROXY_PORT` while preserving the
original IP and UDP destination. Use a nonzero `TPROXY_PORT` distinct from
UDP port 53, which the service reserves as the original reply source port.
Keep `TPROXY_BYPASS_MARK` distinct from the interception routing mark and
exempt it from interception and proxy routing.
The service needs permission to open transparent sockets and set socket marks.

```ini
[dns-rust]
LINUX_BACKEND = TPROXY
TPROXY_PORT = 5300
TPROXY_FAMILIES = dual
TPROXY_INTERFACES = eth0 eth1
TPROXY_BYPASS_MARK = 0x80000000
```

`LINUX_BACKEND=HELPER` remains the default. The transparent path uses the
original ingress and source port for replies. `TPROXY_FAMILIES` selects the
required ingress listeners independently of `[dns] DNS_EXIT`. Use `ipv4` or
`ipv6` for a single-family policy. The default `dual` requires both listeners.
For a VRF, list its ingress member interfaces in `TPROXY_INTERFACES`.
Locally generated traffic redirected through loopback requires a separate
original-socket mechanism.
[Linux receiving path](../../adapters/dns-service-std/NATIVE_BACKENDS.md#linux-transparent-ingress)

## Windows automatic interception

`WINDOWS_BACKEND=WFP` opens the installed GNUnet DNS control device and starts
capture with the original bound DNSSTUB sockets. Run the service with access
to the device. The default device ACL grants this access to LocalSystem.
Neither WinDivert nor Wintun DLL configuration applies to WFP.
WFP and WinDivert do not read the TUN interface name or addresses.

```ini
[dns]
SKIP_ROUTING_SETUP = NO

[dns-rust]
WINDOWS_BACKEND = WFP
```

`NATIVE_OPEN_TIMEOUT` bounds initial and replacement device open and START.
It defaults to `5 s`. Replacement starts after the old native file has closed.

See the [driver package and operator commands](../../platform/windows/wfp-driver/README.md#package-preparation)
for installation and lifecycle, and the [WFP adapter](../../adapters/wfp-dns-std/README.md)
for the local device contract.

### WinDivert

With `SKIP_ROUTING_SETUP=NO`, WinDivert remains the default.
`[dns-rust] WINDIVERT_DLL` selects an absolute
trusted official WinDivert 2.2 DLL. Its dependencies, exact ABI and documented
thread safety are part of the operator's provider trust. The matching signed
kernel driver must already be installed, and opening capture requires native
administrator privileges. The service uses `NO_INSTALL`: it does not install or
download a driver, create a TUN, or change the machine's routing tables.

```ini
[dns]
SKIP_ROUTING_SETUP = NO

[dns-rust]
WINDIVERT_DLL = C:\GNUnet\WinDivert.dll
```

WinDivert captures outbound IPv4 and IPv6 UDP port 53 traffic and excludes
the service's upstream sockets. See [capture ownership](../../adapters/native-std/WINDIVERT.md)
for reply and teardown behavior.

## Windows manually routed interface

`[dns-rust] WINTUN_DLL` must select an absolute trusted official Wintun DLL,
including trusted dependencies and ABI. The service loads that explicit path;
it performs no download or provider search. `WINTUN_RING_BYTES` selects a native
power-of-two ring capacity, default 128 KiB per direction.

`WINTUN_MODE=create` creates the requested `[dns] IFNAME`, configures both address
families, sets each IP family's MTU and raises administrative state.
`WINTUN_MODE=existing` uses only `IFNAME` to open the adapter; addresses, MTUs
and routing remain with its administrator. Neither mode acknowledges IPv6 DAD or
remote reachability. The original provider/session and GUID/LUID identity remain
owned through packet I/O and shutdown.

```ini
[dns]
IFNAME = gnunet-dns
SKIP_ROUTING_SETUP = YES

[dns-rust]
WINTUN_DLL = C:\GNUnet\wintun.dll
WINTUN_MODE = create
WINTUN_RING_BYTES = 128 KiB
```

Administrator policy must direct intercepted DNS traffic to this interface and
exempt the daemon's `DNS_EXIT` traffic from recursion. `WINTUN_DLL` requires
manual mode; `WINDIVERT_DLL` requires automatic mode. `HELPER_BINARY` is a Unix
option and is rejected for Windows. Local Windows access uses the
[configured listener's DACL](../../adapters/service-runtime/README.md#configured-local-listeners).
`UNIX_MATCH_UID` selects owner access and takes precedence over
`UNIX_MATCH_GID`, which selects primary-group access. Standalone local listeners
default to owner access. A restricted inherited listener needs its creator's
original pre-listen protection. TCP uses the configured IP ACL.

## Resource ownership and shutdown

Shutdown retires the packet source, upstream requests and STATISTICS. Provider
shutdown also drains TCP relays and native callbacks. The service reports a
failure if it cannot confirm helper retirement or capture cleanup. See the
[host lifecycle](../../adapters/dns-service-std/README.md#process-ownership-and-shutdown).
