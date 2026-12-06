# ARM service host

`gnunet-arm-service-host` hosts the official ARM IPC registry, managed listeners
and process/timer state machine over `gnunet-arm-service-core`.
[gnunet-service-arm](../../apps/gnunet-service-arm/README.md) supplies the normal
SERVICE entry. Wire messages follow the [central protocol contract](../../spec/gnunet/README.md).
The [ARM source inventory](../../crates/gnunet-arm-service-core/UPSTREAM.md)
records source anchors for registry selection, listeners and shutdown.

## Source and platform layers

| Module | Responsibility |
| --- | --- |
| `registry.rs` | Configuration selection, bounded native command recipes and borrowed core specs |
| `addresses.rs` | Native family probes, exact ARM resolution hints and endpoint ordering |
| `listeners.rs`, `listeners/bind.rs` | Original listener ownership, preparation state and one-shot core readiness leases |
| `framed.rs` | Retained official frame cursors and bounded output FIFO |
| `process.rs`, `process/` | Typed platform launch context, original-child registry bridge, native image selection and retained control state |
| `reactor.rs` | Public state, borrowed driver and resource limits |
| `reactor/children.rs` | Original process launch, signal and consuming-reap settlements |
| `reactor/clients.rs` | Accepted sources, RX/TX and output handoff |
| `reactor/timers.rs`, `reactor/drive.rs` | Absolute restart targets, bounded settlements and source rotation |
| `service/` | Shared configuration/foreground/diagnostics, platform startup and native limits, recovery owners |

Registry, address collection, framing, managed listeners and reactor scheduling
share code across Linux, macOS, FreeBSD and Windows. Unix uses the shared exec
helper and consuming PID waits; Windows uses native image creation, provider
activation, qualified bootstrap and original-handle waits. Standalone SERVICE shares its foreground loop with
separate Unix/Windows startup and native limit profiles.

## Configuration and public ownership

`Registry::from_config` selects configured services and composes immutable
recipes. Missing category switches enable both system and per-user services.
Explicit selection, `IMMEDIATE_START`, `START_ON_DEMAND`, `NOARMBIND`, `PIPECONTROL`,
prefixes, options and per-service configuration retain their documented source
meaning. Source-form GNUnet commands and SIMPLE executable/argv0/whole-options
remain distinct. Local native bytes are not protocol text.

The caller owns the formal state, managed listeners, dedicated child registry,
reactor state and LIST scratch. `State::new` fixes the service registry and the
TCP and Unix admission policy for the lifetime of its control listeners.
`Driver` borrows these owners and a platform launch context. Reborrowing retains
the admission policy, pending native operations, partial frames and timers.
See [reactor ownership](REACTOR.md#external-owners-and-cancellation).

## Native command arguments

Windows normal-service recipes preserve the binary and fixed configuration/debug
arguments as native strings. Only configured prefix/options fragments use the
shared GNUnet command parser. The shared process layer composes the argument array
and resolves its image against the explicit environment/cwd, so native path
backslashes and spaces never pass through Unix escaping. Explicit textual recipes
retain their documented parser contract.

## Windows service accounts

A Windows service with `USERNAME` set to the ARM account keeps the normal
launch and listener routes. To select a different account, configure a
native GNUnet service with an absolute `CONFIG` path. Set
`WINDOWS_LOGON_CREDENTIAL` to the name of a Generic Credential in the Windows
Credential Manager store accessible to ARM. Specify the target account in the
credential and store its password as UTF-16LE. `IMMEDIATE_START = YES` with
`NOARMBIND = YES` starts a self-binding service when ARM starts.

For managed activation under a different account, configure `PORT`,
`UNIXPATH`, or both. ARM installs the selected account's SID and optional
primary group in the local listener DACL before listening. ARM retains
original-node cleanup authority, and existing parent directories must allow
the intended clients to traverse. ARM probes an existing local endpoint
under the selected account and reclaims it only after a connection refusal
and an exact match to the original file object. Other probe failures leave
the entry in place.

ARM transfers listeners before the child runs and waits for its qualified
startup status. A different Windows session uses a protected global section.
ARM needs an already enabled `SeCreateGlobalPrivilege` to create this section
outside session 0.
[Windows activation](../native-std/SOCKET-ACTIVATION.md)

The target account needs `SeBatchLogonRight` and access to its executable,
configuration and data. Windows requires ARM to hold `SeIncreaseQuotaPrivilege`
and, depending on the token, `SeAssignPrimaryTokenPrivilege`. Loading the profile
requires an administrator or LocalSystem with `SeBackupPrivilege` and
`SeRestorePrivilege`.

ARM loads the verified account's profile before building its environment and
launching the service over a private control pipe. Native cleanup starts after
the original child process exits. Process exit status and profile cleanup errors
are reported independently.
[Windows startup](../service-startup/README.md#windows-identity)

## Listener preparation and cancellation

`bind_registry(...).await` and `bind_address(..., LocalListenerAccess).await`
prepare actual native endpoints. Whole-registry preparation starts once and
reports `NotStarted`, `Incomplete` or `Complete`. Cancellation or failure retains
all earlier listeners; restarting preparation from zero is refused. Drop the
retained owner to abort. Nonfatal endpoint failures remain inspectable even when
preparation completes.

Local paths and access are prepared through the shared
[listener boundary](../service-runtime/README.md#configured-local-listeners).
The ARM control listener uses `UNIX_MATCH_UID` and `UNIX_MATCH_GID` in `[arm]`
for both endpoint creation and admission. UID matching takes precedence. With
neither option configured, ARM creates an owner-only endpoint. Clients must also
be able to traverse its parent directory.
Unix sets filesystem modes; Windows sets an owner, primary group or Everyone DACL.
Malformed local access configuration fails the affected AF_UNIX endpoint before
listener or account preparation. Independent endpoints remain eligible.
TCP uses Unix address reuse or Windows exclusive address ownership. IPv6-only
and backlog settings are applied before reactor registration. Inherited listeners
acquire no new pathname cleanup authority. Linux abstract listeners retain the
exact name extent returned by the kernel, including trailing zero bytes.

Readiness observes the original listening socket without accepting or reading.
A canceled wait retains its registration and one-shot lease. A child later
inherits the original listener and consumes backlog itself. Closing a listener
releases its socket before its owned path guard. See the detailed
[reactor ownership contract](REACTOR.md) for source retirement and shutdown.

## Process, output and error contracts

Native admission proves process creation; it does not prove exec, readiness or
remote work. Admitted children enter both native and core mappings before
fallible later acknowledgements. Consuming exit observations remain retained
until acknowledged. Capacity refusal creates no ghost child; original setup,
clock, I/O and cleanup failures retain their causes. Native recovery retains
private publisher descriptors and control owners together with the original
registry, including children that have not confirmed import.

The core reserves reply bytes on demand within `FRAME_SLOTS` and `FRAME_BYTES`.
The host reserves space in the send FIFO before taking the original reply
allocation. When an embedded caller supplies a fixed frame buffer, the handoff
copies that frame instead. The shared
[IPC receiver](../service-runtime/README.md#framing-and-cancellation) allocates
incoming frame bodies on demand.
Partial reads and writes retain their cursors. A blocked client cannot prevent
another source's close or original child retirement. RX/TX and source classes rotate;
empty TX and disarmed listeners do not suppress idle restarts. A timer retains
its original UTC target and native subscription across canceled waits and clock
changes. Cooperative settlement yields preserve unfinished effects.

Managed listeners close before shutdown stop effects. Manual drain keeps ARM control
IPC available until final cleanup. Persisted self-stop requester sockets remain
owned until explicit State drop. An IPC self-stop and an external stop both arm
the same TERM and KILL/reap deadlines; repeated requests keep the original
deadlines. Original child registries must be drained even when a driver view is
dropped.

## Reference tools

`tools/verify.py` covers native listener profiles; `tools/reactor_verify.py`
adds current-source C/Rust client/daemon combinations. Both require an unchanged
normal official C build receipt and a fresh output directory outside the input
trees. They copy the ARM package, workspace manifest and lockfile, then use
Cargo metadata to check the isolated package's dependencies, features and
targets before building it.

On Unix, `cargo xtask verify test` builds the production ARM spawn helper and
passes its Cargo-reported path to the tests. For a direct package test run, set
`GNUNET_TEST_ARM_SPAWN_HELPER` to that absolute executable path.

The Windows `windows_reactor` target uses fresh native child processes, private
working directories and loopback listeners. It covers queued listener transfer,
qualified readiness, canceled driver reborrowing, cooperative control and native
termination followed by consuming exit. Cross compilation checks its source;
execution requires a Windows runner.
