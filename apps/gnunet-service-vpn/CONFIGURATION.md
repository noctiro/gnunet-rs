# VPN service configuration and device contracts

## Startup and identity

The executable uses the [shared SERVICE startup](../../adapters/program-std/README.md#service-startup).
On Unix, startup captures any transferred TUN descriptor alongside
activation and parent control. In daemon mode the child owns those resources
and performs native device setup after applying `USERNAME`. New local
listeners are prepared under the target account. `[vpn] UNIX_MATCH_UID` and
`UNIX_MATCH_GID` default to false and control both new socket permissions
and kernel peer admission; existing inodes keep their owners.

The service flushes `READY vpn` once the TUN, routes and IPv6 DAD are ready
and CADET is attached. It then acknowledges the managed parent within the
startup deadline before accepting local requests. This gate runs once and
does not check remote exit reachability.

## Configuration keys

| Official `[vpn]` key | Default |
| --- | --- |
| `IFNAME` | `vpn-gnunet` (macOS fresh mode can select a free unit) |
| `IPV4ADDR`, `IPV4MASK` | `10.11.10.1`, `255.255.0.0` |
| `IPV6ADDR`, `IPV6PREFIX` | `1234::1`, 32 |
| `MAX_MAPPING`, `MAX_TUNNELS` | 200 each |

The service also reads shared listener, ACL, identity and lifetime settings.
`VIRTDNS` and `VIRTDNS6` belong to the surrounding DNS configuration.

## Device selection

`[vpn-rust] TUN_MODE=fresh` is the default:

- **Linux:** Launches the privileged `gnunet-helper-vpn` selected by
  `Configuration::suid_binary_path`, after applying `USERNAME`. The Rust helper
  exclusively creates the TUN. It uses the [official helper transport](../../adapters/tun-std/API.md#linux-vpn-helper):
  five arguments and type 185 frames carrying Linux PI. The service checks
  the kernel interface, addresses, routes and DAD independently of pipe I/O.
  `HELPER_INPUT_TIMEOUT` defaults to 5 s starting at the first byte of a
  partial stdout frame. Without `MTU`, the kernel value is kept and either
  helper may be used. An explicit `MTU` requires the Rust helper
  (`GNUNET_VPN_HELPER_MTU`) and exact native readback.
- **macOS:** Opens utun under the selected account. Omit `[vpn] IFNAME` to let
  the kernel choose, or set an available `utunN`.
- **FreeBSD:** Exclusively creates a TUN and renames it to `[vpn] IFNAME`.
  `[vpn-rust] TUN_RECOVERY_FILE` defaults to
  `$GNUNET_DATA_HOME/vpn/tun-recovery` and must expand to an absolute path.
  Only fresh FreeBSD mode accepts this key. The
  [checkpoint](../../adapters/tun-std/RECOVERY.md#checkpoint-recovery)
  retires the saved device before allocating another.
- **Windows:** Creates an adapter using the provider below.

### Windows Wintun

`TUN_MODE=existing` opens the adapter named by `[vpn] IFNAME` and verifies its
configuration without changing it. Both modes require an absolute
`[vpn-rust] WINTUN_DLL` path to a trusted official provider.
`WINTUN_RING_BYTES` sets the [ring capacity](../../adapters/native-std/WINTUN.md#packet-io-and-waits)
(default 4 MiB per ring). Only enabled families receive MTU changes and
queries.

`[vpn-rust] LOCAL_ACCESS` may be `owner`, `group` or `everyone` subject to
`UNIX_MATCH_UID` (owner only) and `UNIX_MATCH_GID` (owner or primary group);
UID matching takes precedence. The default is owner, or group when only
group matching is configured. Inherited endpoints keep their original
[listener protection](../../adapters/service-runtime/README.md#configured-local-listeners).
TCP uses the configured IP ACL.

After packet loss, the [VPN coordinator](../../adapters/vpn-std/COORDINATOR.md#session-recovery)
retires the affected flows and verifies configuration before admitting
another packet source; CADET and local IPC can continue independently.
One `CONFIGURE_TIMEOUT` covers draining, restart and verification. Backoff
ranges from 100 ms to 1 s. Successful native packet I/O or one second of
service without observed loss ends the episode. In
[physical recovery](../../adapters/vpn-std/COORDINATOR.md#physical-interface-recovery),
a reappearing device is borrowed. Only a device created in fresh mode may
be recreated and configured. Borrowed devices never confer route deletion
authority.

### Unix descriptor adoption

`TUN_MODE=preopened` consumes a uniquely transferred kernel TUN/utun
descriptor identified by decimal `GNUNET_VPN_TUN_FD`. The device must already
match the native plan and any supplied `[vpn] IFNAME`. The service reads its
framing from the descriptor and does not rewrite its configuration.

## Shutdown and native ownership

The original helper's pipes close before its wait result is collected.
See the [helper transport](../../adapters/tun-std/API.md#linux-vpn-helper) for
partial-write and wait semantics. Direct provisioning follows the
[native route contract](../../adapters/tun-std/API.md#native-address-and-route-execution);
an existing route must be checked with an exact query. Native cleanup
retains outstanding effects under the original device owner.

## Exit discovery

`[vpn-rust] EXIT_DISCOVERY=regex` is the default. Internet flows query the
configured `[regex]` service on demand. The selected peer goes to CADET for
authentication. A timeout, EOF or connection failure leaves discovery
inconclusive. An expired flow cancels its search.

Change the 16 concurrent searches and 10 s send, 30 s first-result and 60 s
total job limits with `REGEX_SEARCHES`, `REGEX_SEND_TIMEOUT`,
`REGEX_FIRST_RESULT_TIMEOUT` and `REGEX_SEARCH_TIMEOUT`. Set
`REGEX_IO_SLICE_BYTES` for the I/O budget. Limits must be nonzero, with
send ≤ first result ≤ total job time.

Use `EXIT_DISCOVERY=configured` for fixed gateways. `CONFIGURED_EXITS` accepts
up to 64 semicolon-separated entries:

```text
PEER  prefix|any  tcp|udp|icmp|icmp6|any  first-last  native|linux|darwin|freebsd|windows
```

`PEER` is a 52-character GNUnet identity or 64 hex digits. The first entry
matching the destination network, transport and port wins. ICMP uses the
Internet destination's family and port zero regardless of the local lease's
family. Each entry selects the gateway's AF profile. An empty list supports
named SERVICE redirects but cannot select an Internet gateway. Named SERVICE
requests bypass Internet exit discovery in either mode.

`PEER_AF_PROFILES` assigns AF profiles to named service peers and
REGEX-discovered exits. Use up to 64 semicolon-separated `PEER PROFILE`
entries with the same identity and profile syntax. Duplicate decoded
identities are rejected. `PEER_AF_PROFILE` sets the fallback. Without an
assignment or fallback, VPN sends `linux` to a REGEX-discovered gateway to
match the Linux-only C helper, and `native` to a named service. Incoming ICMP
replies carry their own AF, including for named TCP and UDP services.
`IPC_AF_PROFILE` overrides `native` for local IPC. See
[EXIT's reply profile](../gnunet-daemon-exit/CONFIGURATION.md#peer-address-families).

## Resource bounds and scheduling

The defaults are 8 local MQs, 32 requests per MQ, 256 shared request slots,
200 leases and 200 flows. All flows share 16 slots of 2,048 bytes and 4
larger slots of 65,575 bytes. Override the local budgets with
`MAX_CLIENTS`, `REQUESTS_PER_CLIENT`, `REQUEST_SLOTS`, `PACKET_SLOTS`,
`PACKET_SLOT_BYTES`, `LARGE_PACKET_SLOTS`, `LARGE_PACKET_BYTES` and
`PACKET_BYTES` in `[vpn-rust]`. Packet bodies grow as needed, with the
sum of slot capacities capped at 64 MiB. CADET application payloads are
limited to 64,348 bytes.

Other `[vpn-rust]` settings include `MTU` (native default 1280),
`ENABLE_IPV4`, `ENABLE_IPV6` (both true), `IDLE_TIMEOUT`,
`IPC_INPUT_TIMEOUT`, `IPC_SEND_TIMEOUT`, `PEER_INPUT_TIMEOUT`,
`TUN_SEND_TIMEOUT`, `CADET_SEND_TIMEOUT`, `CONFIGURE_TIMEOUT`,
`ADDRESS_WATCH_TIMEOUT`, `STARTUP_TIMEOUT`, `SHUTDOWN_GRACE`,
`MAINTENANCE_INTERVAL`, `IO_SLICE_BYTES` and `CADET_IO_SLICE_BYTES`.
Each deadline is finite and nonzero. Tentative DAD does not extend the
startup budget. Source or address loss after readiness retires the affected
flows.

## Diagnostics and cleanup

`STOPPED vpn` reports source state, pending writes, unconfirmed native
operations, route/flow/buffer debt and REGEX jobs. Cleanup errors retain their
independent causes in the [coordinator](../../adapters/vpn-std/COORDINATOR.md#shutdown-and-resource-bounds).
Shutdown closes REGEX, the IPC/CADET/TUN sources, then Resolver.
