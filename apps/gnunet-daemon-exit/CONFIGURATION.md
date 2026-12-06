# EXIT configuration and native contracts

## Startup and configuration

EXIT uses the [shared PROGRAM startup](../../adapters/program-std/API.md#program-and-configuration-ownership).
It inherits parent control but rejects listener activation. On Unix it applies
`[exit] USERNAME` before opening devices or providers. Windows verifies the
configured account against the process token. See [launch examples](README.md#configuration-and-launch).

The official `[exit]` keys are `ENABLE_IPV4`, `ENABLE_IPV6`, `EXIT_IPV4`,
`EXIT_IPV6`, `IPV4ADDR`, `IPV4MASK`, `IPV6ADDR`, `IPV6PREFIX`, `TUN_IFNAME`,
`EXIT_IFNAME`, `EXIT_DNS`, `DNS_RESOLVER` and `USERNAME`. Enabling an Internet
exit enables the corresponding TUN family. IPv4 masks must be contiguous;
IPv6 prefixes must be below 127. `EXIT_IFNAME` selects physical egress;
`%` or `-` disables that selection.

### TUN and routes

Set `[exit-rust] TUN_MODE` to one of the following:

| Mode | Device |
| --- | --- |
| `fresh` | Default with an enabled IP family. Linux starts the privileged `gnunet-helper-exit` selected by `Configuration::suid_binary_path`; other systems create the native TUN directly. |
| `direct` | Creates and configures the device under the selected account, which needs native administration privileges. |
| `preopened` (Unix) | Consumes a uniquely transferred kernel TUN descriptor, selected by decimal `GNUNET_EXIT_TUN_FD` before configuration or runtime creation. Aliases with parent control or activation descriptors are rejected; the device is qualified after account setup. |
| `existing` (Windows) | Opens the named adapter and verifies its configuration without changing it. |
| `none` | Default when both IP families are disabled. DNS-only operation uses no TUN, routes or helper. Non-DNS ports require a TUN and an enabled family. |

`LINUX_TUN_PI` selects Linux packet framing; `UTUN_UNIT` selects macOS utun.
A supplied `TUN_IFNAME` must match the device. FreeBSD fresh/direct mode
creates and renames a TUN exclusively. Its `TUN_RECOVERY_FILE` defaults to
`${GNUNET_DATA_HOME}/exit/tun-recovery` and is accepted only for those modes.
The [checkpoint](../../adapters/tun-std/RECOVERY.md#checkpoint-recovery)
retires the saved device before allocating another and fences unresolved
allocation intents.

Direct native `MTU` defaults to 1400. The Linux helper normally keeps the
kernel MTU. An explicit value passes `GNUNET_VPN_HELPER_MTU` to the Rust helper
and requires exact readback. The C helper does not accept this override.
Values must fit the enabled-family minimum and the 65,527-byte raw frame cap.

The Linux helper takes six arguments: TUN name, physical egress or `-`, IPv6
address or `-`, IPv6 prefix, IPv4 address or `-`, and IPv4 mask. It exchanges
type 185 frames with the Linux PI prefix. `HELPER_INPUT_TIMEOUT` (default 5 s)
starts with the first byte of an incomplete stdout frame. The privileged Rust
helper performs requested forwarding and IPv4 masquerading before admitting
packets; those administrative changes persist on shutdown. With direct
provisioning or egress setup disabled, the operator supplies the deployment's
routing, forwarding and firewall/NAT policy.

`ROUTES` accepts up to 32 semicolon-separated `numeric/prefix` or
`numeric/prefix@gateway` entries in enabled families. A gateway must match the
prefix family. Native provisioning tracks
[actual route effects](../../adapters/tun-std/API.md#native-address-and-route-execution);
only routes confirmed as created by EXIT are its cleanup responsibility. In
helper and Windows existing mode, each requested route must already match
the kernel state.

### Named redirects and Internet policy

Sections ending in `.gnunet.` accept `TCP_REDIRECTS` and `UDP_REDIRECTS`
with space- or semicolon-separated `local_port:hostname:remote_port` entries.
Use `localhost4` or `localhost6` for the configured TUN address. Use brackets
around IPv6 literals. Other names require a configured GNUnet Resolver. EXIT
retains up to 256 mappings, opens each CADET hash once and rejects duplicate
`(hash, protocol)` targets. The hash follows the official SHA-512 name
descriptor with the local port in its first two bytes, in network order.

For each enabled Internet family, configure `[exit] EXIT_RANGE_IPV4_POLICY` or
`EXIT_RANGE_IPV6_POLICY`. The same policy gates Internet traffic and generates
REGEX announcements. An empty or all-excluded policy admits no Internet traffic
and opens no announcement connection. `POLICY` and `DEFAULT_ALLOW` are rejected.
TCP and UDP share the port set; ICMP uses port zero. Named redirects and DNS
have their own gates.

### DNS exit

`[exit] EXIT_DNS=YES` requires the CADET service and a numeric UDP
`DNS_RESOLVER`. `[exit-rust] DNS_RESOLVER_PORT` defaults to 53 and
`DNS_RETRY` to 1 s. The DNS port can work without public discovery. Public
discovery uses the configured PILS and DHT services: after the CADET port
opens, EXIT signs the official DNS advertisement with the node's
[configured PILS profile](../../adapters/pils-std/README.md#profiles) and submits DHT
block type 10 under SHA-512 of `dns`. It normally refreshes every 15 minutes
with a three-hour expiry. Dependency failures retry with a new signed intent;
exposed advertisements keep their original expiry.

### Peer address families

Set `[exit-rust] PEER_AF_PROFILES` to a semicolon-separated list of up to 64
`PEER PROFILE` entries. Each peer uses a 52-character GNUnet identity or 64 hex
digits. Profiles are `native`, `linux`, `darwin`, `freebsd` or `windows`.
Duplicate decoded identities are rejected. EXIT selects the assignment from the
authenticated CADET channel's peer and uses it for ICMP replies, including
IPv6 errors on named TCP and UDP service channels.

For unassigned peers, EXIT uses the first supported IPv6 AF value in an
admitted request. Until then it uses `[exit-rust] PEER_AF_PROFILE`, which
accepts the same names and defaults to `native`. The explicit reply assignment
and the received wire AF remain independent on each channel.

### Resource limits

Use `[exit-rust]` for the following controls:

| Area | Keys |
| --- | --- |
| Startup and device | `CONFIGURE_TIMEOUT` (10 s), `DAD_TIMEOUT` (10 s), `ADDRESS_WATCH_LIFETIME` (60 s), `SERVICE_LOOKUP_TIMEOUT` (10 s), `STARTUP_TIMEOUT` (30 s), `SHUTDOWN_GRACE` (5 s) |
| REGEX announcements | `REGEX_POLICY_RULES` (512 total IPv4 and IPv6 rules, maximum 4,096), `REGEX_FRAME_BYTES` (65,535), `REGEX_IO_SLICE_BYTES` (frame bound), `REGEX_SEND_TIMEOUT` (10 s), `REGEX_JOB_LIFETIME` (6 h), `REGEX_RECONNECT_DELAY` (1 s) |
| Core | `MAX_FLOWS`, `MAX_PROCESSING_RECEIPTS`, `MAX_OUTPUT_FRAMES`, `MAX_OUTPUT_BYTES`, `PACKET_BYTES`, `PEER_BYTES`, `DNS_BYTES`, `ENTROPY_DRAWS`, `IDLE`, `INPUT_LIFETIME`, `QUARANTINE` |
| Native | `MAX_CADET_PORTS`, `MAX_CADET_CHANNELS`, `MAX_INNER_FRAMES`, `MAX_DNS_JOBS`, `MAX_DNS_QUESTIONS`, `IO_GRACE`, `FIRST_INPUT`, `TUN_INPUT` |
| Clients | `CADET_FRAME_BYTES`, `CADET_IO_SLICE_BYTES`, `CADET_PAYLOAD_BYTES`, `CADET_SEND_CREDIT`, `RESOLVER_FRAME_BYTES`, `RESOLVER_IO_SLICE_BYTES`, `RESOLVER_QUEUE` |

`MAX_CADET_CHANNELS` × `MAX_INNER_FRAMES` must fit the processing receipt
table. The Resolver uses 128 slots with 256 bytes of name storage per slot.
REGEX refreshes every 30 minutes, with compression 4 for IPv4 and 8 for IPv6.

## Windows Wintun

A TUN-backed deployment requires `[exit] TUN_IFNAME` and an absolute
`[exit-rust] WINTUN_DLL` path to a trusted official Wintun provider.
`WINTUN_RING_BYTES` sets the [ring capacity](../../adapters/native-std/WINTUN.md#packet-io-and-waits)
(default 4 MiB per ring). Fresh/direct mode configures a new adapter;
only enabled IP families receive MTU actions and queries.

EXIT uses [shared Wintun recovery](../../adapters/tun-std/WINDOWS.md#explicit-recovery)
under one `CONFIGURE_TIMEOUT` budget per outage. Retry backoff ranges from
100 ms to 1 s. Actual packet I/O or one second of service without observed loss
ends the episode. CADET, DNS and old-flow cleanup continue while Internet REGEX
announcements wait for a verified replacement and its CADET port writes.
[Physical reopen](../../adapters/tun-std/WINDOWS.md#physical-reopen) requires
confirmed absence of the original interface and routes. A reappearing adapter
is borrowed; only a daemon-created adapter can be recreated and provisioned.

## Readiness and retirement

`READY` requires the interface plan, requested routes, IPv6 DAD where enabled
and complete CADET port writes. For nonempty Internet policies it also requires
local REGEX ANNOUNCE writes. `advertisement_ack=none` means there is no
remote REGEX or reachability confirmation. An invalid or missing IPv6 address
stops forwarding; an IPv6 watcher that reaches its lifetime is replaced by
a fresh bounded query.

On stop, EXIT retires DNS discovery and REGEX work before configured route
cleanup, packet and CADET teardown, and Resolver exit. It retains separate
errors for those operations. Interrupted route changes retain their observed
effects; an unresolved route on a persistent preopened device requires
operator reconciliation.

## Original helper and terminal ownership

EXIT closes the original helper pipes, requests stop and awaits the child.
`helper_submitted` and `helper_received` report helper pipe traffic;
`tun_written` and `tun_read` report native descriptor operations. The
[helper transport](../../adapters/tun-std/API.md#linux-vpn-helper) defines
partial write and wait results. The Rust helper stops and waits for its active
setup command when it handles TERM; an external C helper's process status
covers only that helper.
