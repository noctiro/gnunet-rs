# ARM service core

This package implements pure ARM server state. The
[native host](../../adapters/arm-service-std/README.md) supplies configuration,
listeners, child processes and the daemon reactor.

The default build is `no_std` and does not allocate. Callers supply the service,
client, listener and output slots. The optional `alloc` feature lets an output
slot allocate its frame bytes on admission. Both profiles use the same owner and
wire codec.

## Construction and identity

Create caller `OwnerScope`, immutable host-prepared `ServiceSpec` registry in official enumeration/head-insertion order, metadata arrays and independent `FrameSlot` slices. `Owner::new(&mut scope,specs,services,clients,listeners,frames,abi)` preflights the complete representable LIST before resetting metadata.

A native host can validate `ServiceInventory` before binding and then construct
the owner with `Owner::with_inventory` and one slot per successfully bound listener.

All public client/service/child/native/frame/listener/readiness/timer/final-shutdown tokens borrow the original nonzero-sized scope. Scope equality and hashing use reference identity (`ptr::eq`/`ptr::hash`), never identical marker field values; Debug output is no permission proof. Runtime foreign-scope tokens reject before mutation. A retained old token prevents safe reborrowing the same scope for another constructor: E0499 negative and positive reinitialization controls execute in `tools/ui.py`. This applies even when constructor resets the same backing slot generations; no stale token can be used against that reset in safe Rust. Metadata internally stores unbranded private keys so no stale scope borrow is hidden in reusable caller storage.

`identity()` retains this same scope identity even for an empty or fully drained
registry. `owns_service()` checks original registry membership; it does not grant
an old service token renewed spawn, listener or child authority.

Register managed listeners only after the host really owns each successfully bound socket. Configuration phase permits this, not client admission. Drive `startup_next` through every initial spawn attempt until it returns false; the phase becomes Serving and only then `connect` succeeds. No initial STARTING replay/snapshot is invented. A refused forced preparation does not advance its startup/scan cursor or skip into successful Serving.

## Effects and host input

`NativeEffect::Spawn` is an unexecuted request. Disarm all source service readiness first, perform native fork-admission-equivalent creation, retain native capability under scoped ChildId, then call `spawned`. C's exec-confirming spawn mismatch remains a host prerequisite. `SpawnOutcome::Admitted` does not mean application ready. Native leases are taken once, retained across future cancellation and checked with `native_current` before I/O; stale attempt epochs cannot acknowledge a later TERM on the same child.

Listener Arm/Disarm/Close operations have scoped lifetime/generation/operation tickets and explicit `listener_applied`. Taking an effect does not change state. A pending Arm is retained when desired state changes; its completion is tracked before a subsequent Disarm/Close. Readiness events carry the particular armed-registration epoch, so old registrations cannot launch another generation. ARM never accepts the queued connection. Ordinary operations may be aborted only if the host confirms no I/O occurred; a Close lease cannot simply be abandoned.

Single global IDLE restart scheduling uses leased `TimerEffect` Arm/Cancel, actual `timer_applied`, and scoped `timer_fired`. Abnormal reap requests the source's immediate IDLE task first; only firing enables its scan. A scan computes future UTC wakes. Clock regression rechecks UTC and registers a new task. Cancellation consumes existing task identity without minting a new epoch. A registered or leased task persists until completion/cancellation; stale/foreign IDs cannot affect a replacement.

Valid `reaped` is an owned-child wait result. It always retains/retires child authority regardless of ordinary output/operation counters; failed output becomes explicit recipient resource closure, with queued/reserved buffers revoked. Required reservations include their own generation to prevent reused buffers receiving an old completion. An consumed `demand` event is also irreversible: generation/epoch exhaustion records that registration consumed, pauses siblings, reports Exhausted, and creates no Starting/child/native lease. These actual-input paths do not falsely promise atomic rollback of OS events.

Client requests preflight counters and space for the original reply before
admission. An encoded LIST is a byte snapshot. Each client can have one leased
output; queued frames preserve FIFO order within that client. The host either
retains the bytes before `release_frame` or uses `take_frame` to move an owned
buffer after reserving TX space. It preserves partial writes across cancellation
and reports the logical queue length via `set_mq_length`.

## Cleanup and resource exhaustion

Shutdown requires global timer cancellation before listener closes, **all** parent-listener Close confirmations before **any** child TERM, owned-child waits, then an explicit final generic runtime shutdown lease/ack. `children_drained`, `listeners_closed`, `timer_drained`, `cleanup_ready` deliberately describe different boundaries. Phase Closed occurs only after `runtime_shutdown_applied`; ordinary outputs never imply native cleanup.

During Draining, ARM's own control listener still admits clients: TEST responds
and START returns IN_SHUTDOWN. This follows the native manual-shutdown service
behavior. The managed service listeners described above are distinct owners;
closing them before TERM does not imply early closure of ARM's control listener.

Final listener Close, timer Cancel, final child ShutdownTerm and generic shutdown reuse existing scoped capabilities rather than consuming ordinary operation/output counters. Tests force listener/timer/native/output counters to MAX and still complete the actual-report-driven cleanup chain, including zero client/frame storage. Ordinary new work may return Exhausted; no counter wraps or fake native handle is issued. Unexpected pure Owner Drop invokes no OS effect/callback and makes no completion claim: host retains responsibility for native owners and blocking/final cleanup.

Optional monitor status is dropped by official policy only at logical MQ length>1024. If a source-eligible status cannot fit caller storage, the recipient is explicitly flagged for host closure, not silently counted as an official optional drop. `ReapReport.resource_closures` and `resource_closures()` make this bounded-resource profile visible. Host must actually close/disconnect these clients; resource-closing clients admit no more requests. This is a resource-exhaustion policy, not evidence that C with unbounded successful allocation behaves identically under that artificial limit.

## Reference and verification

[UPSTREAM.md](UPSTREAM.md) records the pinned source behavior, explicit wire ABI
and host scheduling contract. Name comparison uses ASCII byte folding; it does
not select the host's locale implicitly.

The host must settle each synchronous control body or resumable scan before
polling an unrelated external callback. Pure tests inject applied effects and
owned-child wait results; normal service execution exercises the native host.

```sh
python3 crates/gnunet-arm-service-core/verify.py \
  --repository /absolute/gnunet-rs \
  --upstream /absolute/pinned-gnunet \
  --output /absolute/fresh-output
```

The verifier checks source bindings, manifest/dependency equality, core
transitions, scope/frame compile failures with positive controls, workspace
lints and allocation-free target builds. Generated output stays in the selected
directory. See [the test guide](../../tests/README.md) for workspace execution.
