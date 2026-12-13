# Shared GNUnet service runtime

Shared native sockets, framed IPC, clocks and ownership primitives for GNUnet
services and clients. Domain behavior follows the
[central protocol contract](../../spec/gnunet/README.md).

## Platform boundaries

TCP listeners, address ACLs, connections, clocks and framing are shared across
Linux, macOS, Windows and FreeBSD. Native AF_UNIX transport is available through
`local`; configured listener preparation and credentials follow their native
platform contracts.

Clients and socket hosts use the default runtime without process supervision.
On Windows, `named-pipe` provides a duplex byte channel; the listener checks
the connecting client against the original process handle. `child-stdio` registers
Windows child standard streams without selecting a launcher. `process` adds
[child launch and tracking](PROCESS.md) and includes those streams.
Construct `signals::Termination` under an entered runtime after console
detachment. It observes interrupt/terminate on Unix and console
interrupt/break/close/shutdown on Windows. Subscription failure or a closed
stream is an error; dropping it does not restore Tokio's process-wide handlers.

`account::configured_user` reads the service section's `USERNAME` using platform
expansion rules. `account::verify_configured_identity` checks a selected Unix
account against both real and effective primary UID/GID. On Windows it queries the
primary-token SID and checks it against the configured account when present.
Neither check changes credentials or grants access to listeners or files. Service
executables own any account transition through
[service startup](../service-startup/README.md).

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

`local::Listener` and `local::Stream` use native AF_UNIX stream sockets on
Unix and Windows. Windows validates the socket role before registering the
original handle. Its listener constructor takes an already bound socket;
`BoundListeners` owns configured path preparation and cleanup.
`Connection::unix_peer_process_id` queries the original socket on Windows
and returns `None` for TCP. This observation does not admit the stream.

Windows `UNIXPATH` names must be valid Unicode encoded as UTF-8, fit the
native socket address and contain no NUL. CLIENT preserves official path
shortening, including the `/` delimiter and hash suffix.

## Admission and connection ownership

`service_options` reads IPv4/IPv6 ACLs and `TOLERANT`; the service driver
enforces them before protocol admission. `Listener::poll_canonical_connection`
prepares the accepted socket and closes it on fatal initialization failure,
returning the cause and bounded option diagnostics.

A `Connection` owns one stream and at most one `ConnectionLease`. The lease
drops before the stream. A second attachment returns the existing connection
and offered lease unchanged. The [client host](../client-std/README.md) owns
CLIENT endpoint selection and Resolver use.

## Framing and cancellation

`Framed<Origin>` owns one stream, receive cursor and send queue. Dropping a
wait or receiving Interrupted preserves partial progress. Remove only output
with zero bytes written; a started frame must drain or the stream must retire.
Apply each original tagged write receipt before handling subsequent input.
`retire_for_replacement` closes the stream and yields an empty offline FIFO.
New offline output moves to the replacement with the original receive limit.

Use `reserve` before an encoding step that advances protocol state.
`enqueue_owned` moves admitted storage and returns it with its tag on refusal.
The split-frame APIs accept owned or shared prefixes and shared tails without
joining them. `remove_unwritten_by_origin` can cancel either shape before
exposure.

The queue charges whole-frame or remaining wire bytes as selected by its
caller. The backing allowance counts spare capacity and hidden headroom across
the queue, up to one maximum outgoing frame. An allocation that does not fit
is compacted to its visible bytes. Shared bodies are charged in full to each
recipient; a partial write can release wire credit while retaining the
backing. Control reservations can admit compact frames even when the backing
allowance is full. Metadata, reusable short-frame storage and RX buffers
are charged separately.

Exact reads stop at the current frame. `ReceiveAhead<N>` can keep up to `N`
additional bytes inline while exposing only one frame at a time. Count only
bytes read from the stream as native progress. The reader validates length
before allocating; incomplete input stays with the original stream. For a
service with its own send queue, `FramedRx::with_read_ahead` keeps the same
staging and cursor together. `poll_read_bounded` checks the owner's current
allocation allowance when a validated header needs more storage.

| Receive operation | Ownership |
| --- | --- |
| `try_take_frame` | Moves a completed allocation when it fits the recipient's budget and the cache bound; otherwise copies the visible bytes. Refusal leaves the frame available. |
| `ReceiveStorage::TransferLarge` | Allows an eligible large frame to move through `take_large_frame`. |
| `ReceiveStorage::TransferSelected` | Selects a layout by size and headroom for retention with `with_frame_input` or `try_retain_frame`. The allocation and cache share the receive bound. |

Use `retained_storage_bytes` for current backing and `storage_commitment_bytes`
when reserving maximum receive capacity. A completed frame stays readable until
released or transferred. Release, reuse and retirement wipe owned storage;
shared or transferred storage is wiped when its final owner drops. Terminal
read errors preserve read progress and independent write work.

Drain output before `poll_shutdown`. Its first native attempt freezes
admission across canceled waits; the receive half remains owned. Local
shutdown does not establish peer delivery. Retire the stream after shutdown
or a terminal native failure.

## Clocks and waits

`service::ActivityBudget` lets IDENTITY, NAMECACHE and NAMESTORE yield once
after eight consecutive activities. Each poll still runs at most one turn.
A native wait or caller deadline ends the run; dropping a wait does not reset
the service's budget.

The service supplies its logical clock. A wait deadline bounds one poll loop;
the original operation deadline bounds the work itself. `clock::Bounds`
combines finite canonical and monotonic targets that can only tighten.
`BoundsError` distinguishes expiry, overflow and source failure, including
a source failure named Deadline. `DeadlineGuard` arms the native timer before
clock callbacks and checks expiry again afterward. Use logical
`clock::Deadline` where scheduling permits rollback or an infinite target.

`RegisteredListener` owns a checked native listener and confirms readiness
without consuming a connection. On Unix, `RegisteredReadiness` owns the
original FD until it deregisters for extraction. `RegisteredIo` lends that
FD for one caller operation per poll; a stale hint followed by WouldBlock
rearms the waker without resubmitting the I/O.

`FramedSources` keeps original deadlines with source slots. First complete
input clears the admission deadline. Input and output targets persist until
consumption and drain respectively. Removing a source invalidates its waker
and deadlines; domains still verify the current slot identity.

`SocketPolicy` distinguishes an unavailable address family from protection
or resource failures before binding. `DatagramScratch` lends one bounded
buffer to multiple sockets and can transfer the original allocation after
a receive. The zeroizing variant erases returned bytes; overflow reports
the sender and length without exposing truncated data.

`RouteMonitor` supplies hints to rescan rather than a complete event history.
Transient failure retires the subscription before retry; recovery can miss
changes. An unsupported platform uses timed scans. Failed cancellation
retains the original owner and prevents reopening. See the
[native route decoder](../native-std/API.md#interface-snapshots-and-datagrams)
for macOS and FreeBSD event classification.

## Configured local listeners

`local_listener::prepare` returns the unregistered socket, path guard and native
diagnostics. The service registers it for accept; ARM can instead register it
for demand. Preparation sets access before listen, leaves an existing entry
untouched if its stale probe is canceled, and closes the socket before path
cleanup.

`BoundListeners::bind_configured` binds configured `UNIXPATH` and TCP endpoints
without using activation. Missing or zero PORT permits local-only operation.
When at least one endpoint succeeds, alternate failures are available in
`failures()`. Unix filesystem access and kernel peer credentials are separate;
Windows local admission uses the original listener DACL. Only descriptor
exhaustion during accept or stream initialization can suspend listeners.

Windows creates missing parents with protected DACLs. The existing final
parent must be an ordinary directory owned by the process user, SYSTEM or
Administrators, with no mutation rights for other principals. Exclude
concurrent namespace and ACL changes during setup. The selected primary
identity creates and binds the endpoint. Winsock checks write access to the
protected socket node at connect.

Owner-only access satisfies either local restriction. Group access grants the
selected user and its primary group access; UID matching wins when both flags
are set. A requested local check refuses outgoing streams, bare external
listeners and TCP. TCP keeps its own IP admission policy.

Windows stale cleanup requires a refused connection and the original file ID
at the same path. Removal needs extended POSIX disposition and can fail on
unsupported volumes or sharing violations. `BoundListeners::close` closes
sockets first and returns failed path owners for retry. Drop is best effort.

## Windows activation

Prepare an AF_UNIX listener with `local_listener::prepare` or
`local_listener::AccountBind::listen` for a verified service account. Supply
`PreparedLocalListener::launch_source()` to the
[Windows launcher](../service-startup/README.md#windows-parent-bootstrap),
and keep the owner through service retirement so it can clean up the path.

`Activation::from_sockets` qualifies owned listener sockets;
`from_imported` takes sockets from the [one-shot import](../native-std/SOCKET-ACTIVATION.md).
Both limit admission to 4,096 listeners. `BoundListeners::bind` parses
`UNIX_MATCH_UID` and `UNIX_MATCH_GID` before binding or using activation.
`from_activation_with_access` requires original publisher ACL evidence
for restricted AF_UNIX listeners before any registration. An unrestricted
consumer can use `from_activation`. Enter an I/O-enabled runtime before
registration; path cleanup stays with the creator.

## Unix activation and path ownership

Call unsafe `capture()` once during fresh single-threaded startup, before other
resources can claim the original activation descriptors. Validation finishes
before ownership transfer. Numeric `LISTEN_FDNAMES` can name nonconsecutive
FDs. Stdio listeners relocate and leave `/dev/null` behind. Capture sets
nonblocking and close-on-exec, and removes only `LISTEN_FDS`. Inherited paths
are never unlinked.

`BoundListeners::bind` uses nonempty activation or binds configured endpoints.
`prepare_before_identity` prepares inherited and TCP endpoints; the caller
changes identity before `finish_with_access` creates local paths.

Configured listeners do not change umask. The access levels assign modes to
new socket and parent pairs before listen: owner 0700/0700, group 0770/0750 or
everyone 0777/0755. Group access uses the service's effective group. Existing
parent permissions stay intact. Private ARM bind variants use a serialized
temporary umask and require excluding unrelated umask users and file creators.

Stale probing considers only socket inodes and waits at most five seconds.
Cleanup unlinks only a matching device/inode after closing its listener.
The caller must exclude concurrent path replacement between check and unlink.

See [native process ownership](PROCESS.md) for child control and waits, and
the [runtime test profile](../../tests/README.md#verification-commands) for
verification.
