# Apple DNS Proxy binding

The base `gnunet-apple-dns-proxy` crate supplies interface selection and flow
read limits without linking Apple frameworks. The `provider` feature adds the
native provider class, the original UDP and TCP flow owners, Network.framework
upstreams and bounded callback lifetimes. It builds the Network interface and
URL operations with Xcode's Swift compiler. The [Apple DNS provider host](../apple-dns-provider-std/README.md)
uses this binding to run the [shared DNS service](../dns-service-std/README.md).

## Provider and entry point

`provider::Controller::register` registers `GNUnetDNSProxyProvider` and reserves
its lifecycle slots and incoming-flow queue. It does not activate an extension.
The [macOS executable](../../apps/gnunet-service-dns/macos/README.md) and
[Apple SDK](../../platform/apple/README.md#dns-proxy-provider) supply the system
and app extension entry points, respectively.

`Controller::poll_event` yields exclusive `StartRequest`, `AcceptedFlow` and
`StopRequest` owners. Startup supplies a bounded, absolute configuration path.
The host calls `StartRequest::ready` after its configured listeners, gateway
and sources exist. Rejection or an unfulfilled startup owner reports failure.

The bridge retains each incoming UDP or TCP flow before returning YES. Its
noncloneable loan has one `adopt` operation. If adoption fails or the unopened
loan is dropped, both directions report `NEAppProxyFlowErrorAborted` to the
source application. The bridge and native connection constructors reserve each group
against the original session's resource limit. Callbacks keep their group's
reservation alive through native disposal. `StopRequest::poll_complete` requires
closed admission and all original reservations released. Dropping a stop
obligation requests cancellation without invoking its void success completion.

## Containing-application management

On macOS the `control` feature enables the AppKit application, extension
requests and preference manager. Its build uses Clang to obtain the
SystemExtensions delegate protocol from the SDK and does not need the
provider's Swift overlay.

`application::Application` validates the containing APPL bundle and drives one
management owner on the main thread inside the real AppKit event loop. A private
common-mode timer performs bounded polling; completion stops the application
loop with an original preallocated wake event.

`extension::Operation` submits explicit activation or deactivation requests.
Progress distinguishes user approval, replacement decisions and final completed
or after-reboot results. Replacement is refused by default; an explicit upgrade
policy checks the original bundle identities and exact proposed version.
The native SDK independently enforces signing/team and deployment policy.
The fixed request registry includes operations whose Rust poll owner was
dropped. Those original request/delegate loans retire only after the terminal
callback and deferred main-queue disposal. A wait deadline grants no cancellation
or rollback authority.

`management::Manager` exclusively owns the process's native DNS preference
manager, including callbacks still retiring after owner drop. Load, apply,
disable and removal are serialized. Mutations require freshly loaded preferences
and an exact provider identity; native stale-configuration errors are retained
without overwrite retries. Disable preserves the original provider protocol.
A malformed owned configuration path is reported separately so explicit repair
or removal remains possible. Save success requires reload before observing the
next snapshot; saved enablement is distinct from actual provider readiness.

The [containing application](../../apps/gnunet-service-dns/macos/README.md#containing-application)
composes these operations.

## Flow availability and endpoints

Flow adoption requires macOS 15+, iOS and iPadOS 18+, or visionOS 2+ selectors
and checks the native class before use. `UdpFlow` and `TcpFlow` remain on their
adopting thread; neither is `Send` or `Sync`. Callback contexts retain independent
thread-safe native owners.
The unsafe raw-object adoption methods remain available for custom integration;
the provider's safe accepted-flow loans establish their exclusive ownership.

Native endpoints retain their original `nw_endpoint_t`, including hostname,
Bonjour and URL values. UDP supplies the original `localFlowEndpoint` when
available and observes the same flow again after opening to retain any local
endpoint the SDK supplies then. A scoped UDP peer needs an explicit IPv6 zone
and the original local endpoint. Numeric endpoints of the same scoped address
class must agree on the zone.

TCP opens without supplying a local endpoint; the SDK preserves any endpoint
bound by the application. The provider checks the route after the flow opens,
before starting any upstream connection. For link-local IPv6, the remote
endpoint's explicit zone must match the index of the original
`nw_interface_t` retained for the upstream.
See [Apple flow opening](https://developer.apple.com/documentation/networkextension/neappproxyflow/open%28withlocalflowendpoint%3Acompletionhandler%3A%29).

For TCP peers in the [deprecated site-local prefix](https://www.rfc-editor.org/rfc/rfc3879.html#section-4)
(`fec0::/10`), the upstream
[requires](https://developer.apple.com/documentation/network/nwparameters/requiredinterface)
one interface. For an application-bound flow, the original
[flow interface](https://developer.apple.com/documentation/networkextension/neappproxyflow/networkinterface)
takes precedence over the destination's site scope. The connection uses the
same IP address and port or the same URL with the host zone removed. This lets
the required interface be the connection's sole routing selector. The flow
and the public peer observation retain the original endpoint. The adapter
captures the interface in the flow admission and successful open callbacks before transferring
their results to the provider worker. Reconcile those snapshots with the
interface seen immediately before opening and before upstream creation. If a
read crosses into an application binding, sample the interface again between
two positive binding reports. A binding first reported during opening or before
selecting an unbound route supersedes earlier unbound observations. A binding
supplied at any of these stages is sufficient. If an application binding is
reported without its interface, the configured provider resamples it with
backoff within the original TCP opening deadline. During that wait it neither
writes an interface nor reserves or starts an upstream. The provider refuses
conflicting bindings or an interface it cannot observe before the deadline.
It checks caller-supplied sockets again after opening; their peer address
cannot establish the application binding.

For an unbound flow, reconcile the interface reported before or after opening
with the [remote endpoint interface](https://developer.apple.com/documentation/network/nwendpoint/interface).
A literal URL zone uses the original retained URL even if its Swift projection
is opaque. Its name or index must resolve when selecting the unbound route.
An unavailable zone cannot select a default interface.
If an address endpoint has an explicit nonzero `sin6_scope_id` without a native
interface projection, resolve that index using
[Darwin's unbound routing semantics](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/netinet6/in6_src.c#L1062-L1069).
When the flow and peer supply no interface or scope, a deployment may configure a
[default site interface](../dns-config-std/README.md#apple-provider-settings).
Resolve its name when the flow opens. Any selected interface must agree with a
nonzero original `sin6_scope_id`. Set the selected interface on the flow if
needed and require it on the upstream. Refuse missing, unavailable or conflicting
routes before opening the upstream. Immediately before submission, the provider
confirms the selected name and index, checks the flow binding and enforces the
opening deadline. If the application binding first appears at this check and
the provider has not written the flow's interface, discard the unstarted
connection and select from the application binding. Recreate the destination
without its site selector, or keep waiting within the original deadline if the
application interface is still missing. If the provider already wrote the
interface, it cannot verify that the observation is independent and refuses
the flow. If submission fails, clear the exact interface installed by that
attempt if the flow still holds it and remains unbound. Close the original
flow with the failure. A new client connection
gets a new flow and a fresh route selection. If the selected interface stops
working after startup, the relay fails without switching interfaces.

`Connection::site_local_tcp_route` gives the applied interface index and its
source for diagnostics. A flow interface includes the stage it was first seen.
The provider logs these facts when a site-local relay retires, including refusals
before submission, without recording its peer or payload. See the
[signed test fixture](../../tests/native-fixtures/apple-dns/README.md#verify-the-probe-evidence).

TCP qualifies the full numeric URL host before passing the original URL to
Network.framework. Encoded NUL in the host and unrepresentable interface
selectors are refused. Site selection uses numeric endpoints supplied by the
flow; an opaque hostname remains subject to native resolution and routing.

Multicast cannot select a local endpoint or TCP peer. UDP reply sources and fixed resolver peers
cannot be multicast, unspecified or limited broadcast. IPv4-mapped IPv6 uses
the IPv4 eligibility checks and retains its original SDK representation. Local
wildcards remain permitted.

## UDP operations

| Admission | Observation | Contract |
| --- | --- | --- |
| `begin_open` | `poll_open` | Open this original flow once. |
| `begin_read(ReadLimits)` | `poll_read` | One bounded batch or `Read::End`. |
| `begin_write(&[u8], ReplyEndpoint)` | `poll_write` | One datagram through its original flow and endpoint. |
| `request_close` | `poll_retirement` | Request both directions closed and observe callback disposal. |

`Datagram` pairs zeroizing DNS bytes with a noncloneable `ReplyEndpoint`.
`FlowId` is process-unique and never reused; equal network tuples or DNS IDs do
not share authority. A foreign endpoint is refused before write submission.
`WriteRejected::into_parts` returns the cause and original endpoint. The caller
keeps ownership of the borrowed bytes and the SDK owns its immutable copy.

`ReadLimits` bounds datagram count, individual size and retained DNS allocation
capacity per completion. The native adapter caps a DNS body at 65535 bytes.
The [interception engine](../../crates/gnunet-dns-interception/README.md)
supplies the 65519-byte IPC limit that the DNS service uses to set its read
bounds. Accepted data and refusal counts are returned together. SDK arrays are
borrowed during their callbacks; native storage is separate from these Rust
allocation bounds.

The host admits these datagrams to the same `Gateway` and PRE/POST engine used
by packet sources. No IP envelope or additional GNUnet wire field is generated.

## Native multicast exchange

`begin_read_with_multicast` adds `ReadDatagram::Multicast` to the bounded read
result. The request retains the exact group destination and captured bytes.
`begin_multicast` accepts it only on its original flow and requires the
original bound SDK interface and a concrete local unicast address and port.
Explicit IPv6 link zones must match that original interface's observed index;
site and wider zones are never interpreted as interface indices.
It starts one Network.framework group and submits the original datagram once
after native readiness.

`poll_multicast` yields the native send result, replies and retirement. A
single receive slot bounds retained data. Each reply carries the original
message's unicast sender after the SDK-supplied local endpoint, family, port
and zone checks. The caller supplies DNS reply correlation and the exchange
deadline. Cancellation retires the group state and receive registrations and
any submitted send. The retirement receipt retains a successful native send
even if it arrives during cancellation. Flow closure also cancels its group.

Enable this path with the [port 53 relay setting](../dns-config-std/README.md#apple-provider-settings).

## TCP operations and upstreams

`TcpFlow` has one open, read and write operation slot. `begin_read(maximum)`
bounds the copy of the SDK delivery; `TcpRead` returns owned bytes or EOF.
`begin_write(&[u8])` makes an immutable native copy before submission, allowing
the host to reuse its Rust buffer after completion. `close_read` and
`close_write` preserve independent half-close directions. On relay failure,
`abort` reports an Apple flow error on each direction still open. The relay
retains the original error and polls the outstanding callbacks to retirement.

The SDK's `readData` can deliver part of a DNS frame or several frames at once.
The provider copies one delivery of up to `MAX_TCP_CHUNK_BYTES` (1 MiB),
allocating for the bytes that arrive. It drains that buffer in configured
transfer chunks before reading again. A larger delivery fails without
forwarding a partial result. TCP stays outside the GNUnet UDP interception
phases.

`Connection::tcp` starts asynchronously after the original flow opens.
`Connection::try_tcp_with_site_interface` allows retry while an application
binding has yet to expose its interface. The connection retains the original
remote endpoint and `FlowId` and reserves capacity in the original session
for managed flows. It applies the [selected interface](#flow-availability-and-endpoints)
before native submission and copies flow metadata to the native parameters on
macOS. Rejected candidates detach their state callback and release their
reservation. A route conflict ends retries for that flow.

`Connection::peer_addr` is a fallible numeric observation; an opaque endpoint
does not become invalid because that observation is unavailable.
`matches_tcp_flow` checks original construction provenance independently from
numeric address equality. `Connection::udp_in_provider` reserves a connection in
the supplied session for a numeric unicast resolver endpoint with a nonzero port
and the original IPv6 zone where required. `Connection::udp` is available for
standalone use. These constructors use Network.framework. Each connection has
one bounded send and receive in flight.
TCP FIN shares the send slot; received bytes precede any accompanying error.
Cancellation retains these operations until the final cancelled state and
callback disposal. The provider route uses these connections, rather than
assuming BSD sockets are excluded from recursive capture.

`Connection` exposes native state and completion observations without extending
deadlines. The DNS host applies fixed readiness/send bounds and retains callback
loans after expiry; a timeout does not establish whether native acceptance later
occurred.

## Completion and retirement

Operations reserve one-shot publication slots before submission. Callback
publication moves an owned result into its reserved slot and wakes the current
poll owner. Results become observable only after the original callback block
releases its arguments. Duplicate invocation grants no additional completion;
panics are contained at the native boundary.

A successful flow write callback means acceptance into the associated socket's
receive buffer, not application consumption. Immutable `NSData` arguments stay
retained through callback disposal. Retained Rust DNS allocations zeroize when
released; native SDK allocations have their own lifetime.

After close, poll outstanding open/read/write results before `poll_retirement`.
Flow retirement does not consume those results for the caller. Connection
retirement drains abandoned results after cancellation. Neither a cancelled wait
nor `Drop` replays bytes or frees SDK-borrowed storage. Void SDK close methods
provide no close acknowledgement.

See [release acceptance](../../spec/gnunet/external/RELEASE.md#application-sdks)
for signed deployments.
