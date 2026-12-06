# Embedded GNUnet peer

`gnunet-node-host` runs RESOLVER, PILS, TRANSPORT, PEERSTORE, NAT, CORE, NSE,
TOPOLOGY, DHT, CADET, SETU, NAMECACHE, REVOCATION and GNS in one host. Select
TCP, UDP, raw QUIC, HTTP/3 and UNIX datagram communicators independently.
The services use GNUnet IPC and peer wire formats.

## Configuration and lifecycle

Call `Node::new` with a configuration, private state and IPC directories,
a peer transport profile, resolver inputs and timing budgets. Call
`Timing::start` before loading configuration or preparing host resources so
preparation and readiness share one startup deadline. The driver checks for
expiry when it starts and before it publishes readiness.
The state directory contains `peer.key`, the NSE proof file and the TRANSPORT,
TCP, UDP and CADET journals. It also contains the NAMECACHE file, REVOCATION
inventory and GNS expiry checkpoint. The IPC directory must fit the target's Unix socket
address. Embedded service sockets use owner-only permissions on Unix and
owner-only DACLs on Windows. On Unix, the generated configuration also
selects owner peer credential checks for services that use them. The host
keeps both namespaces stable while the node runs.

An application can provide bootstrap HELLO files in its data directory's
`hellos` child through `Settings::bootstrap_data_dir`. The configuration file
can also select this source through `[paths] GNUNET_DATADIR` and
`[peerstore] USE_INCLUDED_HELLOS`. Keep the asset directory stable
through startup. PEERSTORE verifies each HELLO under the configured discovery
profile and stores accepted records before serving clients. TOPOLOGY observes
those records through the same PEERSTORE monitor used for subsequent HELLOs.
Restarting with the same files reuses the existing public records.

`[PILS] PROFILE` selects the node's identity derivation and defaults to
`reference029`. Embedded services validate their local profile against that
choice. `[transport-rust] HELLO_PROFILE` can independently select the remote
signature coverage. Embedded TOPOLOGY uses the same verification profile;
an explicit `[topology-rust]` profile must agree with the node's selection.

Run `Node::run` with a clock, network-change receiver and stop future on a Tokio reactor with I/O and
timers enabled. Local clients use `Node::configuration()` to obtain the
configured IPC endpoints. Readiness requires TOPOLOGY's initial PEERSTORE
monitor synchronization, the bound SETU endpoint, the recovered NAMECACHE and
REVOCATION stores and the bound GNS endpoint. It reports the local
identity and the bound endpoints of every enabled communicator. It does not
wait for any remote connection.
TRANSPORT starts aggregate PILS address publication after the host accepts
readiness. The communicators continue to submit address changes to TRANSPORT
during startup.

`CommunicatorSelection` selects TCP, UDP, QUIC, HTTP/3 and Unix independently.
By default each uses its configured listeners, if present. An explicit IP
selection replaces that communicator's bind addresses; its other settings
still apply. Set `[communicator-tcp] BINDTO` for a TCP listener. Set `BINDTO`
for IPv4, `BINDTO6` for IPv6, or both under `[communicator-udp]`.

QUIC and HTTP/3 each accept the standard `BINDTO`. For explicit listener
lists, set comma-separated `BINDTO4` or `BINDTO6` values in
`[communicator-quic-rust]` or `[communicator-http3-rust]` and omit that
profile's standard `BINDTO`. Embedded hosts can also supply the addresses
through `QuicBindings::try_from_addresses`. Readiness reports every bound
endpoint. Each profile shares its connection limits and address publication
across its sockets. See the
[QUIC and HTTP/3 configuration](../quic-communicator-std/README.md).

`TcpSelection::OutboundOnly` runs TCP dialing and multiplexed sessions without
a TCP listener. Other communicators and direct IP DHT keep their own settings.
Use `CommunicatorSelection::outbound_tcp_only()` to disable all other
communicators as well.

On a host with AF_UNIX datagrams, set `UNIXPATH` under `[communicator-unix]`
to a separate socket directly inside the private IPC directory. Readiness
reports its payload MTU. The [UNIX testing communicator](../unix-communicator-std/README.md)
trusts sender claims in local datagrams, so use it among processes sharing
that trusted namespace.

CADET uses CORE neighbors, TRANSPORT address hints and the node's DHT for
path discovery. DHT subscribes to the node's NSE over the original local
service interface.

Hosts can create a notifier and receiver with `network_changes()` and pass the
receiver to `Node::run`. Forward native path changes to the notifier. The
communicators, direct-IP DHT and NAT use the hint to advance their interface
scans. When the host has a DNS snapshot for the current network,
`set_dns_upstreams` replaces the upstream list and signals the same scan owners.
An empty list removes all upstreams. Socket
binds, static hosts and local Resolver connections retain their owners.
`ResolverInputs::Datagram` uses the snapshot channel. Enabling `system-dns`
adds `ResolverInputs::System` for hosts that delegate DNS policy to the OS.
Nodes that require socket protection use the datagram resolver.
[Resolver backends](../resolver-std/README.md#platforms-and-entry-points)

```rust,ignore
let node = Node::new(Settings {
    config,
    bootstrap_data_dir: None,
    paths: Paths { state, ipc },
    communicators: CommunicatorSelection {
        tcp: TcpSelection::Explicit(IpBindings::new(Some("127.0.0.1:0".parse()?), None)?),
        udp: IpListenerSelection::Explicit(IpBindings::new(None, Some("[::1]:0".parse()?))?),
        ..Default::default()
    },
    socket_policy: SocketPolicy::default(),
    vpn: None,
    resolver,
    nat_reversal: Default::default(),
    timing: Timing::start(Duration::from_secs(20), Duration::from_secs(5))?,
})?;
let exit = node.run(clock, Default::default(), stop, publish_ready).await?;
```

Stop the node by completing its stop future and awaiting the same `run`.
GNS retires before REVOCATION and the application VPN. SETU follows, then
CADET and REGEX, DHT, NSE and TOPOLOGY, and CORE and the enabled communicators.
NAT, TRANSPORT and PEERSTORE follow, then PILS, NAMECACHE and RESOLVER. A failed child
triggers the same retirement. The initiating error and independent service
failures are returned together.

Enable `nat-reversal` and set `Settings::nat_reversal` to
`NatReversal::Programs` with a deployment-owned `NatHelperPrograms` pair.
The service handles
requests over private NAT IPC and supervises its own helpers.
[NAT helper contract](../nat-std/README.md#embedded-service)

## Name resolution

Use `Node::gns_endpoint()` with the official GNS IPC client after the node
announces readiness. GNS uses the node's NAMECACHE, DHT, REVOCATION and
RESOLVER connections. For delegated DNS queries the datagram resolver and
GNS share the application upstream snapshot. Each recursive operation keeps
its original snapshot; replacing or clearing upstreams affects new operations.
With system DNS, nameserver hostname lookups go through the node's Resolver
and direct DNS uses the same native bootstrap source as standalone GNS.
The application socket policy applies to direct GNS DNS sockets.

## Application VPN

Supply the original `VpnProvider` in `Settings::vpn` to start a private VPN
service after its CADET and REGEX dependencies are ready. Internet redirects
use official REGEX exit discovery by default. The private REGEX service uses
the node's DHT and PILS. Set `[vpn-rust] EXIT_DISCOVERY=configured` to select
only the configured fixed gateways and omit REGEX.
Node readiness includes actual route installation. Drive the platform packet
and settings provider while the node starts and drains. On Unix,
`SocketPolicy::protected` applies the deployment's protection to each original
Internet socket before use.
Use the default policy where the deployment already enforces upstream detours.
[Provider contract](../vpn-std/COORDINATOR.md#application-providers)

The embedded [NAT service](../nat-std/README.md#embedded-service) uses the configured
interface scan, STUN and UPnP policies. Privileged reversal requires helper authority
from the deployment.
