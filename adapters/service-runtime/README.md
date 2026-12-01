# Shared GNUnet service runtime

Shared native sockets, framed IPC, clocks and ownership primitives for GNUnet
services and clients. Domain protocol engines remain in their own crates. The
behavior reference is GNUnet v0.29.1, revision
`346358e26d4dcc2dc4f51bef5d52dca29c7d8165`; compatibility requirements are defined
by the [central protocol contract](../../spec/gnunet/README.md).

## Platform boundaries

TCP listeners, address ACLs, connections, clocks and framing are shared across
Linux, macOS, Windows and FreeBSD. Native AF_UNIX transport is available through
`local`; configured local listener preparation, credentials and process ownership
have separate platform contracts. Remaining native backends are tracked in
[implementation status](../../IMPLEMENTATION_STATUS.md).

`BoundListeners::bind_tcp(&config, section)` binds official TCP IPC from `PORT`,
`BINDTO` and `DISABLEV6`. `PORT` must be nonzero. It does not open `UNIXPATH` or
adopt inherited handles. Unix listeners set `SO_REUSEADDR`; Windows listeners set
`SO_EXCLUSIVEADDRUSE` before bind. IPv6 sockets set `IPV6_V6ONLY`. Binding is
nonblocking with backlog 5. At most 64 resolved addresses are admitted. If all
endpoints fail, binding fails; partial success retains alternate errors in
`failures()`.

`BoundListeners::bind_local(path, access)` binds one explicit local endpoint using
the same native preparation as configured services. Permissions or Windows ACLs
are established before listen; original socket/path cleanup and preparation
diagnostics remain on the returned owner. It grants no peer-credential proof.

Call these methods within the caller's entered Tokio runtime. BINDTO resolution
is synchronous during startup; numeric addresses avoid native DNS. Listener
references borrow their `BoundListeners` owner and cannot outlive it.

```rust,no_run
use gnunet_config::Configuration;
use gnunet_service_runtime::BoundListeners;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
let _entered = runtime.enter();
let mut config = Configuration::default();
config.set_number(b"example", b"PORT", 2086)?;
config.set_value(b"example", b"BINDTO", Some(b"127.0.0.1"))?;
let listeners = BoundListeners::bind_tcp(&config, b"example")?;
# Ok(())
# }
```

## Local streams

`local::Listener` and `local::Stream` use Tokio's Unix owners on Unix. Windows
validates original Winsock AF_UNIX stream/listener roles before registering the
same handle. A private Tokio/Mio carrier supplies generic socket I/O and readiness;
native accept avoids IP-address conversion and TCP options. WouldBlock uses Mio's
rearm path as well as clearing Tokio readiness. No per-connection worker or timer
polling is used. Windows native runtime qualification remains open.

The Windows transport constructor takes an already bound listening socket.
Transport Drop closes only that socket. `BoundListeners::bind_configured` owns
configured endpoint permissions and filesystem cleanup.
`Connection::unix_peer_process_id` queries the original AF_UNIX socket through
the SDK's `SIO_AF_UNIX_GETPEERPID`. TCP returns `None`. Admission is independent
of this observation.

CLIENT attempts use this transport for Windows `UNIXPATH`, including shared
official path shortening. Windows socket names must be Unicode encoded as UTF-8,
fit native sun_path bounds and contain no NUL. The official `/` shortening
delimiter and hash suffix are preserved. These constraints differ from general
Windows filesystem paths, which can preserve isolated UTF-16 units.

## Admission and connection ownership

`service_options` parses the section's IPv4/IPv6 ACLs and `TOLERANT`, retaining the
caller's shutdown policy. The accepting driver must enforce these options; a
successful bind or connection grants no protocol or peer authority.

`Listener::poll_canonical_connection` initializes the original accepted stream
before domain admission. Native initialization retains ordered bounded
diagnostics and the primary fatal error; fatal failure closes the original
stream. Reactor initialization has no select descriptor-number ceiling. Windows
uses Winsock nonblocking mode, native handle inheritance control and TCP_NODELAY.
Unix additionally applies its platform-specific signal and descriptor policy.

`connection::Connection` owns one stream and an optional `ConnectionLease`.
The lease drops before the stream. Attaching a second lease returns both original
owners unchanged. CLIENT endpoint selection and Resolver effects are owned by
[gnunet-client-host](../client-std/README.md).

## Framing and cancellation

`framing::Framed<Origin>` owns the connection, persistent RX/TX cursors and immutable
frame bodies. Canceling a waiting future retains the socket, bytes, cursor
and origin. Only zero-written frames can be removed; a started tail must drain or
retire its whole physical connection. Fatal I/O requires retiring that owner
before reconnecting; Interrupted and canceled waits preserve the cursor.
`retire_for_replacement` closes the original stream and yields an empty FIFO.
Frames admitted to that FIFO while offline move to a new owner on attachment.

`reserve` preflights queue metadata for the current admission step. Each growth
request is bounded by the selected class's frame limit. An empty TX queue releases
large spare capacity when the connection next polls idle. `enqueue_owned` moves
the final allocation without copying; rejection returns its original secure bytes
and origin.
Short copied and directly encoded frames reuse storage owned by the queue. The
storage grows with demand, is counted once, and is wiped when slots are released
or the queue retires.
`enqueue_frame` also accepts shared storage. `SendQueue::enqueue_parts` moves
a prepared prefix and shared suffix into the queue as one frame, without
joining them. `enqueue_shared_parts` also shares the prefix. The suffix can be
a `SharedFrameTail` that exposes part of an original allocation and retains the
whole backing buffer. To cancel a split frame before its first write, use
`remove_unwritten_by_origin`.
Each connection owns its budget and cursor. Shared storage is wiped when its
last reference drops.
Whole-frame or remaining-wire accounting and separate control budgets are
explicit choices. These budgets exclude spare vector capacity, RX storage and
metadata; they are not exact resident-memory caps. Domains own deadlines,
fairness, resource policy and nonce admission.

Each tagged positive write reports its original origin and byte count once.
Report progress to the domain before handling subsequent RX. `Framed<()>` also
supports untracked batching with up to 64 stack IoSlices, bounded by the original
I/O quantum and one native write per poll. Exact reads stop at the current frame.
`Framed<Origin, ReceiveAhead<N>>` can stage up to `N` additional bytes inline.
It exposes one frame at a time and counts only newly read bytes as native progress.
A receive cursor stores the header inline and allocates body storage only after
validating the declared length. It can reuse that storage during a burst and
discards large buffers on the next idle read between frames. A service with its
own write scheduling can use `FrameReader` and transfer a completed cached
body with `take_cached_frame`. Use
`retained_storage_bytes` to observe the storage attributed to one connection and
`storage_commitment_bytes` to include the maximum receive allocation in an
admission budget. These counts attribute the full body to each queue sharing it.
A completed frame remains readable until explicit release or transfer.
`ReceiveStorage::TransferLarge` lets a consumer take an eligible large frame
with `take_large_frame` without copying. The small receive cache and current
body together stay within the receive bound. Partial frames remain on their
original connection. `frame_mut` permits erasing secrets before consumption.
Release, retirement and Drop wipe retained RX; transferred storage is wiped
when its final owner drops.
Removed TX bodies are wiped when their last owner drops. No payload Debug or
mutable admitted-body API is exposed.

`poll_shutdown` begins only with an empty TX queue. The first native shutdown
poll freezes new TX admission across canceled waits; the original connection
and its receive half remain owned. Domains drain original write receipts, poll
write-side shutdown, then retire that connection. Local shutdown does not prove
peer delivery. Native failures retain their cause and require source retirement.

## Clocks and waits

`clock::RuntimeClock`, subscriptions and deadlines carry the caller's logical
time source. Each service owns its clock and subscriptions; framing does not
sample an independent clock or manufacture deadline completion. A caller wait
budget is separate from a protocol operation's original deadline.

`clock::Bounds` admits fixed canonical and monotonic targets without creating a
waiter. It anchors the monotonic target before sampling the canonical source and
checks that target both before and after subsequent samples. `BoundsError`
distinguishes actual expiry, overflow and clock-source failure; a clock failure
whose cause is `Deadline` must not become an operation timeout. NAT primitives
and helper supervision share this contract without depending on each other.

Bounds have private finite targets and can only be intersected or tightened.
`clock::Alarm` adds an exclusive lazy native timer; `clock::DeadlineGuard` owns
the original clock, one subscription and its wake registration. The guard
registers the native alarm before source callbacks, rechecks expiry afterward,
and wakes its owner when either target tightens. HTTP stream leases use the
same bounds check at each actual I/O boundary. Logical `clock::Deadline`
remains separate for scheduling that permits rollback or an infinite target.

`readiness::RegisteredListener` verifies a real stream listen role and owns its
nonconsuming registration. Unix uses an original AsyncFd; Windows uses a private
Tokio/Mio Winsock carrier. Native poll0 confirms cached hints without accepting
or reading. One poll performs at most one confirmation; a stale hint schedules
one guarded turn to register the current waker. The original socket remains
available for checked child transfer. Descriptor registration, descriptor I/O
and listener registration have separate source modules.

On Unix, `RegisteredReadiness` exclusively owns one unchanged descriptor until
it deregisters before `into_owned`. It confirms cached readiness using
nonconsuming native polling and distinguishes IN, HUP, ERR and invalid handles.
Canceled waits retain registration and ownership. `RegisteredIo` attempts at
most one caller operation per poll. A cached hint followed by WouldBlock schedules
one cooperative turn to register the current waker; it does not retry the syscall
internally, replace the descriptor or relax the deadline.
Typed native descriptors remain inside the readiness registration. Receive and
send callbacks borrow that same owner, including its native I/O contract.

`readiness::FramedSources` combines packed source ownership, coalesced readiness
and an index of native frame deadlines. The first complete input clears the
admission deadline. Input and output keep their original targets until the
retained frame is consumed or all queued output drains. Removing a slot
invalidates its original waker and deadlines before reuse. Services still
validate the identity of the current occupant and select the next timer target.

`network::DatagramScratch` lets independent UDP sockets share one cached buffer
with a fixed receive limit. A receive leases storage after readiness and returns
it when processing ends. A caller can retain the original buffer beyond the
workspace borrow without copying the payload. `DatagramScratch::zeroizing`
erases the received bytes before the storage returns to the cache. An oversized
receive exposes its sender and reported length, without exposing a truncated
payload.

`network_change::RouteMonitor` owns one native subscription. The caller polls
its hints to request a scan. A transient failure retires the original
subscription before a paced retry can open another. Recovery and restoration
signal that changes may have been missed. An unavailable platform relies on
timed scans. A cancellation failure retains the original owner for explicit
cleanup and prevents reopening.

## Configured local listeners

`local_listener::prepare(path, access, backlog).await` returns an unregistered
original socket, its path guard and native option diagnostics. Normal services
register it as an accepting listener; ARM registers it for nonconsuming demand.
Both use the same private bind, bounded stale probe and access preparation.
Cancellation during a stale probe leaves the observed existing entry intact.
Native access is set before the first listen. Aggregate field order closes the
socket before retiring its path on failure or Drop.

`BoundListeners::bind_configured(config, section, access).await` binds `UNIXPATH`
and configured TCP endpoints on Unix and Windows without adopting activation.
A missing/zero PORT permits local-only operation. Alternate endpoint failures
remain available when at least one listener succeeds. `LocalListenerAccess`
selects owner, group or everyone filesystem access. On Unix the driver separately
checks kernel peer credentials. On Windows the driver checks the configured
policy against the accepted stream's original listener DACL. A local admission
failure refuses that stream. Only accept or initialization descriptor exhaustion
can suspend listeners.

Windows creates missing parents with protected inheritable DACLs. Existing
parents retain their security; the final parent must be an ordinary directory
owned by the process user, SYSTEM or Administrators without mutation grants to
other principals. Read/list/traverse grants are allowed. Unsupported ACE forms
fail explicitly. Exclude concurrent namespace and ACL mutation during startup.
Directory creation, reclamation and the final bind use the supervisor's primary
identity. The new AF_UNIX node receives its protected DACL before listen.
Winsock enforces write access to the node when a client connects.
[Microsoft AF_UNIX security](https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/#security)

An owner-only DACL satisfies either local restriction. Group access grants
connect rights to the selected primary-token user and its primary group SID.
With both flags set, owner access takes precedence. Activated listeners can
receive their original Windows policy through the
[native activation section](../native-std/SOCKET-ACTIVATION.md). A requested
local check refuses TCP, outgoing connections and bare external listeners.
TCP service admission uses its configured IP ACLs.

`path.rs` selects native parent preparation behind `private_parents`. Unix keeps
its mode/ownership contract in `path/unix.rs`; Windows reuses the native protected
directory implementation in `path/windows.rs`. Application hosts do not create
parallel platform-specific directory policies.

Windows stale-node probes hold an original file handle without automatic
deletion. An ARM account worker probes under the selected account when preparing
its listener. Reclamation requires a connection refusal and matching the exact
path to the original Windows file ID. The original object is reopened for DELETE
and removed with extended POSIX disposition. Volumes without that disposition
and sharing violations return errors. `BoundListeners::close` closes sockets
first and retains each failed path owner for retry. Drop cleanup is best effort.

## Windows activation

External supervisors can prepare a local listener with `local_listener::prepare`
or `local_listener::AccountBind::listen` for a verified service account.
Pass `PreparedLocalListener::launch_source()` to the Windows startup launcher
to publish the original listener and its pre-listen ACL evidence. Keep the
prepared owner alive while the child serves the pathname, or through retirement
if startup fails. The prepared owner retains the socket and pathname cleanup.
[Windows service startup](../service-startup/README.md#windows-parent-bootstrap)

`Activation::from_sockets` validates owned stream-listener roles and native
families before conversion. `from_imported` consumes actual descriptors from
[native one-shot import](../native-std/SOCKET-ACTIVATION.md). The private collection
cannot be populated without validation. Both paths admit at most 4096 listeners.
`BoundListeners::from_activation_with_access` checks every AF_UNIX listener
against the service's configured owner or group restriction before registering
any socket. Restricted listeners need the publisher's original pre-listen ACL
evidence. TCP keeps its independent IP admission policy.
`BoundListeners::bind` parses `UNIX_MATCH_UID` and `UNIX_MATCH_GID` before
activation or binding. A nonempty activation supplies the addresses directly.
Malformed access options are rejected before registration.
`BoundListeners::from_activation` is available to callers without a local
restriction. Both register the original nonblocking endpoints, retain verified
ACL evidence and leave path-cleanup leases with the creator. Enter an I/O-enabled
runtime before registration.

## Unix activation and path ownership

Call unsafe `capture()` exactly once during fresh single-threaded startup,
before creating runtimes, configuration files or logging resources. Its documented
exclusive foreign-descriptor contract applies. Validation finishes before
ownership transfer; later adoption failures are fatal. Numeric `LISTEN_FDNAMES`
selects actual, possibly nonconsecutive descriptors. Stdio listeners relocate
before their old slots receive `/dev/null`. Capture makes listeners nonblocking
and CLOEXEC and removes only `LISTEN_FDS`. Inherited paths are never unlinked.

`BoundListeners::bind(config, section, activation).await` adopts nonempty
activation or binds configured `UNIXPATH` and TCP endpoints. A missing/zero PORT
permits Unix-only operation. `prepare_before_identity` binds inherited/TCP
resources first; `ListenerPreparation::finish_with_access` creates local paths
after the caller's identity transition. These methods do not change identity.

Configured Unix listeners bind without changing process umask. Strict node
permissions are committed before the first `listen`, so a bound stream socket
cannot admit a connection during permission setup. Existing parent permissions
remain unchanged. `LocalListenerAccess`
selects new endpoint/parent modes: owner 0700/0700, group 0770/0750, everyone
0777/0755. The accepting driver separately checks kernel peer credentials.

Stale-path probing considers only socket inodes and has a five-second bound.
`CreatedPath` removes only an absent or matching device/inode path. Listeners close
before path guards run. Metadata checking and unlink are separate operations;
callers must control concurrent path replacement. Register only newly owned paths,
never inherited or foreign endpoints.

`PrivateListener` and private-bind variants expose explicit backlog and permission
ordering for ARM. These lower-level creation-private APIs use a serialized
temporary umask 077 and require excluding unrelated umask users and file creators;
the ordinary configured listener path does not use that guard.
The shared [process contract](PROCESS.md) describes native
command preparation, original child/control capabilities and consuming waits.
Signal policy, persistence and application control files remain service-owned.

## Verification

`signals::Termination` owns native stop subscriptions shared by normal service
hosts. Construct it under an entered runtime after console detachment. Unix
observes interrupt/terminate; Windows observes console interrupt/break/close and
shutdown. Subscription failure or an ended stream remains an error. Drop releases
subscriptions without promising restoration of Tokio's process-global handlers.

The `process` module shares registry-branded child identities across platform
backends. Windows owns original process HANDLEs, bounded active/completed credit
and kernel exit notifications; it exposes explicit native command/handle inputs.
`reap_child` consumes only the selected original child's actual exit receipt,
leaving unrelated active owners and queued receipts intact. Credit releases once.
Unix retains its descriptor/helper/control port. See the
[process contract](PROCESS.md) for launch, cancellation, errors and the remaining
application/activation integration.

`cargo xtask verify runtime` executes native local/TCP, CLIENT/Resolver and
startup, snapshot/restart scenarios and the normal STATISTICS service and Resolver
CLI. Windows uses original child
handles and private byte pipes. Unix workspace tests additionally exercise
activation and credential transitions. Official C comparisons and platform
execution coverage are described in the [test guide](../../tests/README.md).

## Configured command arguments

`process::parse_command` preserves quoted spaces, empty quoted arguments and
escaped bytes, with finite argument capacity and lossless native string decoding.
Only unquoted literal spaces delimit. Apostrophes, tabs, dollar signs and percent
syntax stay literal; the first NUL ends the input. Malformed quotes and trailing
escapes fail before process admission. This corrects the C helper's in-place
compaction defects rather than exposing those defects as a Rust command contract.
Literal executable/fixed arguments in `compose_arguments` are never tokenized.
