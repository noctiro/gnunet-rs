# Architecture

The [compatibility policy](spec/gnunet/compatibility.md) defines what an
official peer, client or service observes. Rust owns the implementation behind
that boundary.

## Layers

| Layer | Owns | Depends on |
| --- | --- | --- |
| [Applications](apps/README.md), [platform SDKs](platform/sdk/README.md) and [tools](tools/README.md) | Configuration, packaging, output and process or application lifetime | The engines, clients and native providers the entry point selects |
| [Public Rust facade](crates/gnunet/README.md#feature-selection) | Rust API paths and feature selection | Portable engines by default; native adapters by explicit feature |
| [Native adapters](adapters/README.md) | Sockets, files, clocks, workers and execution of engine effects | The portable engines and native facilities needed for that role |
| [Protocol engines](crates/README.md#protocols-and-foundations) | Protocol state, authentication, flow control and recovery | Portable foundations and explicit caller-supplied ports for external effects |
| Foundations | [Wire codecs](crates/gnunet-wire/src/lib.rs), [checked types](crates/gnunet-types/src/lib.rs), [cryptography](crates/gnunet-crypto/README.md) and [resource limits](crates/gnunet-resources/src/lib.rs) | Primitives required by their implementation |

Applications are leaves. Shared behavior belongs to the library that owns the
state or resource. Split that library into modules by responsibility. A separate
crate or feature represents a capability a consumer needs to select independently.

### Selecting capabilities

Domain libraries have empty default features. The facade defaults to
`portable` (`no_std`); disabling defaults leaves types, wire formats, resources
and client codecs. `alloc` and `std` extend the selected engines. Enable
dependency features at the consumer unless every consumer needs them.
Production builds select each program's package and features independently;
see the [architecture checks](tools/README.md#architecture-checks).

Keep an IPC client separate from the service it calls, and the service separate
from optional backends. For example, the
[DATASTORE adapter](adapters/datastore-std/README.md) selects a client, a
server or a filesystem backend independently. The
[DHT engine](crates/gnunet-dht/README.md) accepts a block provider; its service
selects `builtin-blocks` for the official registry. Reuse codecs and
primitives at their owning layer so a caller does not acquire unrelated service,
cryptography or native capabilities. Keep backend types and errors at their
adapter boundary.

Release builds retain overflow checks except in `crypto-bigint`, whose
constant-time arithmetic assumes optimized code without overflow checks or
debug assertions. Downstream workspaces set their own Cargo profiles; use the
same package override as the [workspace manifest](Cargo.toml).

## Lifetimes

| Owner | Owns | Replacement rule |
| --- | --- | --- |
| Process or application | Listeners, configuration, logical ports and backing storage | Can outlive an identity or dependency change |
| Identity or physical source | Keys, authenticated context, replay namespace and native drivers | Retires before the replacement takes its resources |
| Operation | Request identity, source generation, deadline and effects | Completes, cancels or transfers outstanding work |
| Result or history | Observed outcomes and durable progress | Cannot grant authority to an expired owner |

Validate stable invariants at the boundary that owns them. Use private
construction, mandatory context and data-bearing states to carry the checked
result. Keep independent facts separate: a write can be exposed and its source
can fail while cleanup is still pending. Instance and generation tokens bind
callbacks and delayed deliveries to their original owner. A copied identifier,
path or reusable slot cannot recreate that authority.

An admitted handshake, signature, ciphertext or call keeps its original
identity. Resolve the identity profile at configuration time; a verification
failure does not select another one. Check live authority where an external
effect is submitted. A handle that can only observe an interface or socket may
report or reject mismatches; delivery needs a capability that selects the
original object.

## Lint exceptions

Use `Result` for input, I/O and resource failures. The workspace denies
runtime `.expect()`, `.unwrap()`, `panic!` and `unreachable!`. A missing
caller-supplied slot is an error; a missing row named by its owner's live index
is a broken invariant. Tests assert outcomes and use `Result` for fallible setup.

Attach `#[expect(clippy::…, reason = "…")]` to the smallest item and name the
invariant or measured tradeoff. One firing fulfills an expectation, so file-level
use can hide unrelated violations. Scope unsafe exceptions to the code that uses
them and document each operation's safety. Match exceptions to the item's
target, feature and test conditions and run
[Clippy on those profiles](tests/README.md#verification-commands).

For size warnings, count reserved rows and concurrent operations. A rare large
variant can inflate an entire queue; boxing a refused value can allocate under
the same pressure that caused the refusal. Return the value offered for
transfer and borrow context the caller still owns. Group arguments at the
resource they describe; fixed formats and caller-owned buffers can justify
keeping a narrower exception.

## Effects and recovery

| Observation | Establishes |
| --- | --- |
| Admission | The owner accepted the work and its reservation |
| Native write | An observed byte prefix reached the local I/O boundary |
| Remote response | The corresponding peer or service produced that response |
| Durable commit | Storage confirmed the required commit barriers |

Keep the initiating cause, completed results and cleanup errors independently.
The consuming domain decides whether a failure belongs to one operation or to
the shared source. Capacity refusal for a peer does not retire other sessions.
Apply protocol limits before local admission limits; a valid reply can be
consumed even when some candidates cannot fit.

Shared framing owns byte cursors and control capacity. Release the receive
cursor when a bounded owner accepts the input. Keep capacity for control traffic
that resolves backpressure. Write deadlines and short-write cursors follow the
queued item. If encoding advances a nonce, reserve the slot and final storage
before encoding so publication cannot fail for lack of capacity.

Canceling a wait leaves the operation intact. Explicit cancellation settles
children or transfers outstanding effects. Remove only provably unwritten work;
drain exposed stream prefixes or retire their source. Do not replay ambiguous
mutations or rewind cryptographic state. Retire old callbacks, drivers and
buffer loans before attaching a replacement.

## Time, memory and storage

- Distinguish canonical wall time, engine-relative monotonic time and native
  deadlines. Capture deadlines once and recheck them at submission. Register
  alarms before asynchronous clock or provider calls. Cleanup has a separate
  allowance; expiry does not prove exit or cancellation.
- Bound payloads, tables, traversal and queued work at admission. Define wire
  limits with their codecs, deployment defaults at composition and reuse
  thresholds in the storage owner. When callers share a provider, intersect
  their limits per resource before allocation or encoding. Keep provider-wide
  limits on the provider; one caller cannot change another's budget.
- Grow packed tables with live rows and reclaim spare capacity after bursts.
  Unlink secondary indexes before slot
  reuse; reserve the row and indexes before publication.
- Borrow for inspection and move the buffer on ownership transfer. Charge a
  queued view for the backing capacity it keeps alive. Copy a small view when
  retaining its backing would exceed the budget. Return the original buffer on
  admission refusal and keep it uniquely owned until it needs sharing.
- Batch I/O where ordering and deadlines permit. Forward vectored writes and
  preserve short writes and backpressure. Let idle owners wait for I/O,
  capacity or timers. Use the [performance workloads](tools/performance/README.md)
  to substantiate throughput or memory changes.
- Keep data barriers, name installation and directory barriers distinct.
  [Native publication](adapters/native-std/src/filesystem/publication.rs) stages
  and flushes the original file before installing its name. Recovery verifies
  held identity and authenticated content. An uncertain commit stays uncertain,
  and evicting cache rows cannot erase replay history.

## Native platform boundaries

Share Unix implementations where contracts match. Keep syscalls, ABI layouts,
credentials and callbacks in native adapters. Automatic selection can omit an
optional capability; explicit selection must satisfy its constraints or fail.
Trusted provider paths must be absolute after configuration expansion.
Keep filenames and command arguments in native encodings until their protocol
boundary. Configuration expansion does not change the environment or working
directory.

Act on retained process, file and device handles. Explicit close reports
failure; its owner retains any outstanding native obligations. Drop is best
effort and does not wait for device destruction or process exit. Process
creation, application readiness and notification delivery are separate
observations.

The [service runtime](adapters/service-runtime/README.md) owns IPC, listeners
and clocks. The [embedded node](adapters/node-std/README.md) owns readiness and
reverse-order retirement across the services and communicators. Standalone
programs add [PROGRAM startup](adapters/program-std/README.md#service-startup);
platform SDKs own their entry points and package formats. Standalone and
embedded services share their domain hosts, including
[PEERSTORE](adapters/peerstore-std/README.md) and
[TRANSPORT](adapters/transport-ipc-std/README.md). Persistent SQLite services
share the [database owner](adapters/sqlite-std/README.md) and own their schemas;
the DHT's disposable cache has a separate lifecycle.

IPv4 and IPv6 share admission and publication rules. The
[IP bind plan](adapters/service-runtime/src/network/bind_plan.rs) keeps family
selection and native scope separate. Only an available-family plan may skip
a family the OS cannot open; bind and protection failures still fail. Apply
bind and protection policy to newly created sockets, leaving inherited sockets
with their original owner. Test each family on its own.

TCP, UDP and QUIC/HTTP3 are independently selected communicators. TRANSPORT
consumes their queues and address reports; each backend owns its framing,
flow control, connection or datagram state and limits. TRANSPORT applies
advertised priority across the queues that can send the current frame.
Portable addresses omit native scope. The service runtime checks numeric labels
and constructs scoped socket addresses; each communicator selects the interface
from its original route or bind authority. Listener order cannot choose an interface.

Packet and device adapters retain the interface, native source and reply
authority. Shared engines receive checked payloads and request-scoped permits.
A service disconnect retires its requests, while outstanding native callbacks
and injections remain with their original owners through completion or rundown.
See [DNS interception backends](adapters/dns-service-std/NATIVE_BACKENDS.md) and
[VPN providers](adapters/vpn-std/COORDINATOR.md#application-providers).
