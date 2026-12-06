# DNS interception host and helper transport

The host composes official DNS client IPC, the bounded interception engine,
DNSSTUB and an explicit packet source. The pure engine owns DNS payload phases;
the host validates raw IP/UDP packets or accepts original application-flow DNS
datagrams and retains source-bound reply permits. Platform modules own child
processes, pipes, devices, flow callbacks and routing controls. The
[backend architecture](NATIVE_BACKENDS.md) records native receiving-path and
deployment requirements.

## Interfaces and framing

`tun-device` adds caller-owned TUN devices. `helper-process` adds the parent
transport that owns the helper child, pipes and shutdown. `helper-backend` adds
device and routing setup inside the privileged helper. The `official-dns-server`
SDK feature selects all three. Unix daemons only need the parent transport to
run the helper; the helper opens the TUN device. Windows daemons select WFP,
WinDivert or Wintun, with `tun-device` enabling Wintun. The Apple provider owns
NetworkExtension flows without a TUN or helper dependency.

The `configured` feature exposes `configured::Service` for standalone DNS
processes that need the ordinary configuration, readiness and shutdown contract. It
uses the [DNS policy](../dns-config-std/README.md) to validate one configuration
snapshot before listener preparation. Its runner
adopts the prepared listeners, clock, diagnostics and parent control. The
application handles argument parsing, daemonization and process identity.

`Server` owns accepted client connections, ACL checks, credentials and partial
frame cursors. Each client can receive callbacks for multiple live requests and
return decisions in any order. The server selects callbacks from the core's
per-client queues and encodes one frame at a time into its final send buffer.
The gateway considers resolver and source work only when the corresponding port
can accept a new operation. `Gateway` owns the server, `PacketSource` and one
`Upstream` with the configured `DNSSTUB_SOCKETS` count (1–16), the core DNS byte
bound and four numeric exit entries. If all reusable DNSSTUB slots are busy,
pending queries keep their original deadlines until a slot opens.
On platforms with child processes, `PacketSource::helper` adopts the original process and pipes.
With `tun-device`, `PacketSource::device` adopts an already configured `AsyncTun`. Windows
`PacketSource::capture` adopts the original upstream-port lease and opens its
WinDivert filter. With `apple-dns-proxy` on macOS, iOS/iPadOS, or visionOS,
`PacketSource::application_flows` accepts original SDK UDP flows through
`admit_flow`. `Gateway::with_upstream` adopts a configured
stub with no live requests; `Gateway::admit_flow` delivers later flows to that
same gateway. A resolver admission refusal drops its query without fabricating
a DNS answer. The gateway correlates replies while borrowing the upstream
receive buffer and releases the original slot after the DNS engine accepts the
answer or cancellation retires the request.

`Helper::spawn` launches the configured absolute executable with six official
arguments: interface, IPv6 address, IPv6 prefix, IPv4 address, IPv4 mask and the
skip-routing flag. Standard input/output use MQ214 and TUN_PI/raw-IP framing.
There is no helper setup acknowledgement or TUN-written acknowledgement.
Process creation and local pipe writes establish neither fact.

## Native packet devices

Native devices transfer normalized raw IP into a zeroizing packet owner. The
[packet adapter](src/packet.rs) checks transport bounds and checksums and
isolates the DNS body. The heap engine takes the compact allocation directly
and does not retain the packet backing. Each admitted request retains a
non-cloneable reply permit containing its original source, request and return
tuple. Raw helper/TUN permits refuse IPv6 unicast link-local and site-local
endpoints without their original zone.

Output builds directly into its final owned frame using the retained tuple and
current DNS response. The engine does not retain IP headers or construct helper
frames. Reply-frame encoding and allocation failures precede effect preparation;
a reply exceeding the native transport limit refuses only its request. A native write
retains one original effect, device write ID, byte extent and absolute deadline;
canceled waits preserve that operation.

Gateway reports distinguish helper pipe acceptance from native whole-packet
submission. `source_retirement` retains either the original process exit or
native device loss/close. Device-close receipts are captured during synchronous
shutdown, including `into_report`; helper processes still require exit polling.
A void Wintun close does not acknowledge final kernel interface removal.

## Apple application flows

The [provider host](../apple-dns-provider-std/README.md) composes this gateway
with the [Apple DNS Proxy binding](../apple-dns-proxy/README.md).
The [deployment paths](NATIVE_BACKENDS.md#apple-provider-path) select it through
`apple-dns-proxy`; the standalone PF helper uses the socket backend.

`PacketSource::application_flows` creates a UDP source on the caller's Tokio
runtime. Pass it and `Upstream::start_provider` to `Gateway::with_upstream`.
Admit original SDK flows with `Gateway::admit_flow`; on refusal,
`RejectedFlow` returns the caller's owner for retirement.

Each flow has one native read, one bounded batch and one write. Closing flows
occupy their original slots until callbacks retire. `FlowLimits` defaults to
32 flows, 16 datagrams and 128 KiB of retained DNS capacity per batch, 65519
bytes per body and five seconds to open. Request capacity pauses new reads;
existing callbacks and retirement continue. A refused send returns its original
endpoint permit and leaves the response available.

`Upstream::start_provider` uses the DNSSTUB retry order for up to four configured
peers, opening Network.framework connections as needed. Failed generations
retain their loans in a separate arena of twice the socket-slot count.
`ProviderUpstreamLimits` defaults to five seconds for readiness and 30 seconds
for send. Native expiry and retirement are driven independently of canonical
time. A busy peer refuses a fresh send so DNSSTUB can try another peer.
Use `standard_owner` when a caller needs original socket reservations.

`flow_relay::RelayPool` forwards TCP with one chunk and one operation in each
direction, preserving order, half-close and partial I/O. The native upstream
retains the original flow endpoint and its open deadline. A
`TcpUpstream::socket` requires matching numeric endpoints and zones, with no
mandated native interface. See the [binding's route rules](../apple-dns-proxy/README.md#flow-availability-and-endpoints).

Drive the gateway to `Stopped` to observe complete source and upstream
retirement. `into_report` initiates cleanup without waiting for callbacks.

## Windows automatic capture

The capture backend uses the [native WinDivert boundary](../native-std/WINDIVERT.md)
with outbound UDP destination-port 53 filtering. Before filter creation, DNSSTUB
binds every upstream slot exclusively. The immutable filter excludes those
original ports by address family; the socket lease prevents their reuse even
when logical requests or the stub stop. Loss of an original socket generation
closes gateway admission before further upstream work.

Each intercepted request retains its opaque original reply address, including
the inbound identity selected from capture-time interface observations. Two
complete views bound the history; refresh keeps the original filter and native
I/O loans. Native observation failures have separate events and counters and
retain the previous views. Qualification or revalidation failure drops
only that query; subsequent captures qualify fresh routes without replaying the
old reply. The packet adapter builds the checksummed reply, and capture injects it
through the same session. Local checksum-offload fields are normalized after IP/UDP extent
validation. No helper envelope or alternate DNS wire format is introduced.
The source keeps one native receive and one original injection; canceled waits
retain their storage. Expiry cancels only that injection and waits for its
original native completion, with a fixed five-second retirement bound after
the first cancellation or hard deadline, whichever is earlier. Known packet-local native network errors also retire only their
query. Failed cancellation, violated packet extent or unconfirmed retirement
closes the source. Original injection completion is polled before logical-clock
work and cannot be stranded by a fresh clock refusal.

Injection admission, late whole acceptance and unknown exposure remain separate
from helper pipe prefixes and unsubmitted TUN packets. The pure engine settles
one stopped packet effect only after actual native retirement. An unsubmitted
TUN write can be canceled independently; partial helper-pipe output still
requires retiring its original source.

Shutdown retains filter-close errors synchronously when no I/O is outstanding;
otherwise retirement drives the original completion loans within the caller's
grace interval. An unconfirmed filter close retains its finite upstream-port
lease until process exit, including post-open setup failure. See the
[WinDivert interface observations](../native-std/WINDIVERT.md#packet-metadata-and-injection)
for native identity limits.

## Process ownership and shutdown

The helper uses the shared [native process owner](../service-runtime/PROCESS.md).
The service stops new pipe work, then drives the original child through its
grace period and records its exit. Unix uses SIGTERM then SIGKILL; Windows
closes stdio before terminating the original process handle. Failed wait
authority fences further Unix PID actions. Windows pipe completions retain
their own storage until IOCP retirement.

Keep pipe acceptance, pending output, forced termination and routing cleanup
separate in the shutdown report. Drop starts retirement; the foreground must
drive it to completion.

## Linux interception policy

The Linux helper exclusively creates TUN, configures both address families,
MTU and link state, and pumps nonblocking stdio and native packet I/O. Only UDP
destination-port 53 queries and source-port 53 replies pass the packet filter.
IP structure and checksums use the shared wire packet primitives.
Raw helper/TUN packets carry no native IPv6 zone. Automatic rules use the
`addrtype` matcher for both families and leave multicast, IPv4 broadcast and
unspecified endpoints on their original paths. IPv6 marking also excludes
mapped IPv4 endpoints and link-local and site-local endpoints. Gateway admission
requires the original zone for scoped endpoints.

Unless `SKIP_ROUTING_SETUP` is enabled, fixed-purpose `ip`, `iptables` and
`ip6tables` commands configure the selected mark and priority. The
[helper routing policy](../../apps/gnunet-service-dns/README.md#linux-helper-routing)
selects those values and the routing table together. The helper uses Linux
routing netlink to observe that table and install the original IPv4 and IPv6
default routes. A missing table is vacant. An incomplete inventory or an
occupied table or priority blocks setup. The helper locks one byte of the
root-only `/run/gnunet-dns-rust.lock` using the kernel network namespace
cookie. Helpers in different network namespaces can share `/run`; helpers in
the same network namespace must share that lock file. Automatic routing needs
`SO_NETNS_COOKIE` and open file description locks. Route mutations verify the
original namespace. A working Netlink task or mutating child keeps the lease
until it returns or exits, even if its caller stops waiting. Control binaries
must preserve the inherited descriptor while making changes.
The helper registers its configured TUN before enabling interception. It
installs routes, policy rules and exemptions before adding the tagged marks.
A stop request prevents new mutations after the current operation settles.
Cleanup reverses the attempted steps before closing the TUN.
If IPv4 reverse-path filtering is strict, the helper sets loose checking on its
own TUN before admitting traffic. Loose checking requires a reverse
route to the source, which may use another interface. Namespace and template
settings are left unchanged. The per-link setting expires with the nonpersistent
TUN. Serialize administrative link changes with helper startup and teardown.
Teardown checks the family, table, device index and lease metric before deleting
the route.

Control binaries come from fixed system paths and must be regular root-owned
files without group/world write permission. The helper requires effective root,
drops effective UID while pumping and regains it for cleanup. It never changes
GID. Daemon/helper group checks protect the upstream-DNS exemption from recursion.

## macOS and FreeBSD interfaces

These helpers create exclusive native utun/TUN interfaces, configure addresses,
MTU and link state, and pump the same IPC framing. The TUN adapter translates
native family headers. macOS accepts `utun` for kernel selection or `utunN` for
an exact unit. FreeBSD creates and optionally renames a new TUN after retiring
any checkpoint-qualified previous owner; a foreign existing interface is refused.
Cleanup remains with the original device owner.

Automatic policy uses an enabled PF instance, an administrator-delegated anchor
and unskipped native IP interfaces, verified after installation and during pumping.
Changed policy or the startup address scope stops the pump without adopting a
replacement. Its locked
durable record lets startup retire an exactly matching old
policy before a new installation. FreeBSD device startup also uses the shared
TUN checkpoint to retire the saved native owner before allocation. See
[PF policy](PF.md) for setup, record ownership and crash-recovery constraints.
`SKIP_ROUTING_SETUP=YES` instead leaves interception and routing policy with the
administrator, including exemption of the daemon's upstream DNS traffic. Effective UID is reduced
while pumping; fixed read-only PF children use the setup user through inherited
saved credentials, without changing the parent's identity. It is restored for
cleanup; setup, packet, privilege-restoration and
close failures remain independent. Windows provider selection is configured by
the service.

## Resource bounds

Each source allocates one concrete backend owner at construction. Packet,
flow, upstream and operation buffers retain separate bounds.

Defaults allow 16 clients, 128 live requests and 4 MiB of shared payload storage.
Native connection storage follows live admissions. The service polls ready
sockets and selects new callbacks separately; each client retains at most one
callback frame. Gateway retains one source input and
at most 16 resolver mappings. Native request records grow with admissions, and
their deadline index stops tracking expired requests while their original I/O
settles. The helper pump reuses one 65535-byte input slab
and one 65535-byte output slab, with one pending TUN write. Application-flow
sources use their separate `FlowLimits`. Gateway-owned DNS frames zeroize.

The gateway's hard request deadline starts with the first complete host receive
observation. It includes time waiting in a native callback batch or for ingress
qualification. A kernel capture can impose an earlier deadline. Partial IPC
frames retain their input deadline. A callback deadline starts at queue
admission, and subsequent decisions leave earlier deadlines unchanged. If one
callback expires, the server closes its original connection before settling all
of that connection's callback effects.
Canceling a waiter preserves its cursor. Source loss never substitutes a
connection or replays exposed payload. The service publishes the six official DNS
counters through STATISTICS; queue/write counters do not acknowledge delivery.

See [service configuration](../../apps/gnunet-service-dns/README.md) for Windows
provider selection, creation/borrow policy and administrator routing, and
[monitor/redirector tools](../dns-tools-std/README.md) for executable interfaces.
