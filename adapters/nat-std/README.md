# GNUnet NAT native host and services

The service path combines pure NAT protocols/state with native network ports.

## Features

The default adapter exposes deadline guards. `stun` adds bound-socket STUN
requests and hostname lookups through a caller-owned Resolver. It uses the
allocation-free NAT protocol types. `ipc` enables the shared IPC server and
configuration proposer. `providers` includes `ipc` and `stun` and adds native
interface scans, NAT registration state and IGD over HTTP/HTTPS.
`reversal` exposes the native helper supervisor. With `providers`, it also
exposes `settings::HelperPrograms`, the discovery service's observer and sender
pair. The challenge server needs only the sender.
`service` adds the shared Resolver broker and embedded startup. `challenge`
adds numeric IPv4 challenge sends and reversal sender supervision. `program`
adds standalone startup. The NAT daemon selects `program,service,reversal`;
`gnunet-nat-server` selects `program,challenge`; NAT-AUTO selects
`program`. The Rust facade's `official-nat` feature selects the provider composition.

## Service and provider interfaces

`server::Server` accepts SERVICE streams, checks Unix/TCP ACLs and decodes REGISTER,
STUN, ADD_GLOBAL and REVERSAL using the configured host ABI. Each registration has
its own ordered notifications. The server visits streams in turn and writes one
official frame at a time per stream. It records an address addition only after
the whole frame is written locally. If the address expires before the first byte,
the server drops the frame; if it expires mid-frame, it closes only that stream.
Removals refer to additions actually written on that stream.

[`helpers::Supervisor`](../nat-helper-std/README.md#caller-driven-supervision) owns native child launch, framing and original wait/retirement without an HTTP dependency. Its shared Bounds keep process-clock and native targets unchanged.

`manager::Manager` owns provider generations, interface snapshots, Resolver DNS,
HOLE_EXTERNAL literal/DNS/AUTO modes, bound-socket STUN observations, IGD
discovery and mappings, and helper processes. A retry starts a fresh generation.
Each request keeps its original logical and native deadlines; cleanup gets a
separate deadline that includes time in the queue. Clock rollback cannot extend
a native deadline. Provider snapshots and expiry take effect independently of
subscriber write progress.

IGD work requires a TCP or UDP IPv4 binding with a nonzero port. A wildcard
IPv4 binding uses the current private IPv4 interfaces; an IPv6 binding never
authorizes an IPv4 mapping. Each mapping stays with its original registration.

IGD selection preserves supported WANIP/WANPPP services from multiple descriptors, instead of statically keeping a highest-ranked service or the first SSDP device. Before any Add, bounded `GetStatusInfo`/`GetExternalIPAddress` reads prefer the first connected service with a nonreserved IPv4 claim; otherwise the first connected service remains the fallback, including a locally rejected external-address read. `Connected` is the standard state and `Up` is the miniupnpc compatibility alias. This permits private/CGNAT gateways without claiming public reachability. A disconnected service or a rejected status read never authorizes Add. Once a candidate is selected, Add failure/exposure/uncertainty never triggers another candidate or mutation replay.

Selection uses the same original Gate, Source, Resolver and both expiry targets throughout. Only explicit endpoint OS refusal/disconnection or local HTTP/SOAP/XML rejection permits another read-only candidate. Clock, original deadline, cancellation, resource and opaque IO refusals stop the scope. Every candidate read error retains its stage, original bounded target and typed cause. One shared `ReadObservations` allocation survives a pending future's cancellation; terminal success, failure, source retirement and abort first drop original IO and then move its observations once. A failed read remains separate from eventual selection or mutation. Mapping announcements preserve GNUnet IPv4 scope: private/CGNAT is LAN and other externally learned addresses are EXTERN. The miniupnpc reserved-address preference and the GNUnet announcement class are separate policies.

A pending job owns its native future across calls to drive the manager. At
completion the manager drops that future and consumes the result once. Mapping
mutations distinguish queueing, dispatch, stream writes, TLS acceptance and a
complete HTTP response. `AddAttempt` records whether an Add was unexposed,
rejected, successful or exposed with an unknown outcome. SOAP718 never
authorizes deletion. Recovery after possible exposure has a separate deadline
and reports cleanup independently of the original failure.

Each Add uses fresh operating-system entropy for a 128-bit identity in the standard `NewPortMappingDescription` field. Cleanup first uses `GetSpecificPortMappingEntry` to check the original internal address/port, enabled state and exact attempt marker; the same tuple alone grants no deletion authority. Foreign, missing-description and otherwise unproven entries are not deleted. The original known mapping receipt or uncertain attempt retains its marker without inventing a GNUnet wire field. The standard IGD query and delete are not atomic, so this check does not eliminate router-side replacement races.

Pure bounded SOAP classification occurs once at the shared HTTP framing boundary, before a post-response clock/expiry wait or failure. Actual Add success/rejection and Delete success/absence remain facts when that independent guard fails; the original guard cause still fails the job. Queued cleanup never refreshes its original deadline. Query SOAP714 is only an absence snapshot: it settles a previously confirmed mapping, but cannot exclude an earlier exposed unknown Add applying later. That case reports absence and unresolved uncertainty independently. Observing the original marker proves that original Add has applied; subsequent DELETE success or its SOAP714 absence can settle that cleanup. `OwnedThenAbsent` keeps the latter fact distinct from absence before ownership was established. TLS-buffered plaintext cannot be treated as known-unsent, and timeout/error/capacity/clock refusal cannot become a removal receipt.

The standalone service selects installed helpers through `SUID_BINARY_PATH`
and `libexec`. An embedded service receives the installed pair from its host.
The supervisor launches each executable directly and owns its generation,
stdout framing, source or interface lifetime, deadline and retirement. A
successful sender exit records two complete local raw datagram sends. A
server line carries an unauthenticated ICMP observation. Port zero is
diagnostic. A nonzero observation is queued once for the current subscribers.
If the whole notification cannot be admitted, the manager reports the helper,
endpoints and cause, then continues reading. Later registrations never receive
the dropped observation. Native child retirement continues while the canonical clock
stabilizes. Source reappearance creates a fresh helper generation.
[Executable interfaces](../nat-helper-std/README.md#executable-interfaces)

`gnunet-service-nat-auto` listens on `[nat-auto]`. It reads serialized
configurations and proposes `ENABLE_UPNP = YES` when the supplied value differs.
Rust ships the IGD backend; the C daemon chooses `YES` or `NO` based on whether
`upnpc` is available. The proposal has NAT type `0`, as in the active C service.
The service does not read ordinary NAT discovery settings, acquire a Resolver,
apply the diff or test connectivity. Each stream's requests are answered in
order. New clients can connect while another stream has queued requests.
The `[nat-rust] FIRST_INPUT_TIMEOUT` applies to the first complete request and
starts again after each complete reply. A malformed request closes that stream.

`gnunet-nat-server` accepts one 16-byte `NAT_TEST` request per connection
within the admission timeout (one second by default). It sends the two
challenge bytes over TCP or UDP, or launches the raw reversal sender. The
request connection closes after admission; the challenge keeps its own
deadline. A graceful stop drains admitted work within the shutdown grace
period. The service sends no IPC acknowledgement and does not read discovery,
STUN or IGD settings.

The three services share inherited listener adoption, service identity policy,
access checks and shutdown. READY reports local listener setup. STOPPED
includes any outstanding provider cleanup.

## STUN configuration

Periodic outward probes require both `[nat] USE_STUN = YES` and a nonempty
`STUN_SERVERS` list. Each entry is a host or host:port; the default port is
3478. The monitor tries servers in order within one job deadline. Each attempt,
including DNS resolution, gets an equal share of the remaining time; a quick
failure leaves more time for later servers. Set `STUN_FREQUENCY` to change
the five-minute interval. Passive NAT
client STUN messages still use the official wire format and `STUN_STALE` policy.

## Embedded service

`startup::serve_embedded` binds ordinary NAT IPC and runs the same server and
Resolver driver as the standalone service. `startup::EmbeddedSettings` supplies
the configuration, clock, network hints and socket policy. The caller drives
the service under its current identity and keeps the configured listener namespace
stable. Interface scans, STUN and UPnP use the configured policy.

A deployment can enable `reversal` and select `settings::Reversal::Programs`
with separate trusted absolute paths for the installed NAT observer and sender.
Ordinary embedded NAT leaves reversal disabled. The deployment owns
the paths and native permissions for the service lifetime. A protected socket
policy rejects this process-helper profile before listener binding. The
existing NAT supervisor owns each helper through bounded retirement. Stop
reports provider and listener cleanup failures.

## Native process composition

`startup::EmbeddedSettings` takes a host-owned `NetworkChanges` consumer. Notifications
coalesce into the existing bounded interface scan and honor `ENABLE_IPSCAN`.
Native deadlines and provider work keep their turns during repeated notifications.
Stopping disables notification-driven scans. A default consumer uses the periodic
scan schedule.

With feature `program`, `foreground::main(Mode)` is the unsafe fresh-executable
entry shared by NAT, NAT-AUTO and the NAT test server. It captures original
activation and parent control before other native owners. Unix applies the
configured process identity; Windows verifies its token and imports activation.
The selected Reporter and clock remain shared with the service. Only NAT
discovery uses the caller-driven Resolver broker. The executables run in
the foreground.

Readiness proves local listener and owner construction. Parent notification has
a fixed native deadline and observes the same stop source and logging failure
latch. Cancellation keeps an admitted status; it never creates a replacement
READY. Foreground diagnostics use the selected Logger. PROGRAM cancellation retains actual
Resolver disconnect errors and pending cleanup reports independently of its
scheduler/task error.

All explicit exits abort original sources before final reporting.
`Server::poll_retirement` then polls original child waits without a canonical
clock, new network operation or renewed deadline. A helper's unknown retirement
increments unresolved cleanup even after its bounded slot is released. Neither
an empty helper table nor a requested kill proves successful reaping.

## Ports and bounds

Discovery uses bounded native interface snapshots on Unix and Windows, original Gate, shared Resolver, application-bound UDP STUN sender (application retains RX ownership), dedicated monitor socket, bounded SSDP and shared mature HTTP/HTTPS1 (length/chunked/EOF) transport, mature quick-xml exact0.42 borrowed UTF8 NsReader with namespace/depth/event/attribute/body limits, no DTD/custom entities/external entities, end-name checks. IGD WANIPConnection/WANPPPConnection1/2 support includes external-IP/add/delete/query; HTTP and HTTPS IGD descriptor/URLBase/control targets use the independent gnunet-http-host owner with verified TLS, shared Resolver and unchanged original logical/native Bounds. SOAP POST does not follow redirects or automatically replay after any exposure; genuine HTTP500 bodies still enter the bounded SOAP fault parser. Default public roots verify hostname/SystemTime validity; callers can supply explicit trust roots through http::exchange_with_tls without disabling checks. No miniupnpc/upnpc/external-ip C utility is called. Native helpers remain platform capability gates, not implicit permission/route/system changes.

The default original selection admits at most eight descriptor locations and 32 supported service entries per description/32 distinct canonical service-control pairs in total. Description and SOAP bodies remain individually capped at 65536 bytes, URLs at 2048 bytes and service URNs at 256 bytes, with the existing XML event/depth/attribute/namespace limits. There are at most eight description reads, 32 status reads and 32 external-address reads. The error allocation is reserved before IO for at most devices+services entries: each description fails at most once, and a service can fail status or, only after successful status, external-address reading once. Invalid control URLs reject the whole description; malformed service entries are not silently repaired. Explicit-location selection is available without SSDP and still uses the same HTTP/SOAP and original bounds.

Official NAT keys control IP scans, UPnP, local-address selection, STUN,
DYNDNS and `HOLE_EXTERNAL`. `DISABLEV6` controls the NAT service's TCP listener;
the registered binding selects the candidate family. Interface scans use
`IFC_SCAN_FREQUENCY`; mapping checks run every five minutes. The `[nat-rust]`
section bounds service resources and deadlines. Pending snapshot changes are
bounded by the effective address limit of each registration. `MAX_EVENTS`
bounds pending one-shot global hints and reversal observations across
registrations.

When a forwarding interface disappears, NAT withdraws only its mapping
addresses and cleans up those mappings using their ownership markers. The
registration keeps its other addresses and subscriptions.

## Limitations

The native Registration/AutoQuery client is supplied by gnunet-nat-client-host
and the optional `clients::nat` SDK edge. The gnunet-nat and gnunet-nat-auto
commands use gnunet-nat-test-host for challenge listening, registration and
test-server calls. The util NAT burst/socket API is supplied by
gnunet-nat-burst-host.

The cleanup queue is fallibly reserved at Manager construction. Original source
retirement revokes core authority first and queues cleanup without a temporary
collection; shutdown likewise needs no source-list allocation. Original query
futures retain their own Mapping rather than duplicating it in job tags. Dedicated STUN probes use one fallible65536-byte UDP buffer, outside the future's
inline storage, and configurable nat-rust MAX_STUN_DATAGRAMS (default1024). Capacity exhaustion is an explicit local error and never a NAT classification. Clock failure while retiring a failed provider aborts the original owner and
preserves the original job error separately. Unknown mapping deletion remains
unknown, including after expiry or failed cleanup admission.
