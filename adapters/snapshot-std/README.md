# Shared snapshot storage

`gnunet-snapshot-host` stores opaque bodies in isolated Rust namespaces. A body
can own zeroizing bytes or retain an immutable encoder with a declared byte
length. Service codecs and business state stay in their own crates. The same
transaction code runs on Linux, macOS, FreeBSD and Windows through
`gnunet-native` original-directory and file operations.

## Public interfaces

```text
Store::open(namespace, directory, backend::Limits) -> (Store, Loaded)
Store::open_durable(namespace, directory, limits) -> (Store, Loaded)
Store::open_durable_under(namespace, base, directory, limits) -> (Store, Loaded)
Store::open_durable_with_provisioning(namespace, root, directory, limits) -> (Store, Loaded)
Continuity::with_durable / with_provisioning(..., |update, loaded| ...)
Store::open_decoded(namespace, directory, backend::Limits, decoder) -> (Store, Loaded<Option<T>>)
Store::commit(expected_generation, body) -> Committed
Store::open_selected_decoded(namespace, directory, limits, object_limits, decoder)
Store::commit_cut(expected_generation, SnapshotCut) -> Committed
Worker::start(Store) -> Worker
Worker::submit / submit_cut / poll / request_stop / shutdown / poll_join
```

`Loaded` transfers recovered bytes or decoded state once. A streaming decoder
gets a bounded reader only when the image exists. Its result is provisional
until the store validates the whole body, even if the decoder stops early.
Both receipts report the original namespace, generation and `directory_sync`
capability. Enable the `worker` feature for the bounded command and result
channel. Its job and completion bind the original worker and checked serial.
Synchronous callers can use `Store` without this feature or a Tokio dependency.

`Continuity` is for a live caller that needs to release the writer lease between
updates. It retains the original directory, marker and lock file identities
through open handles and remembers the last verified image stamp. Each
transaction locks the original file independently. Continued recovery does not
create missing names and refuses an absent, older or divergent same-generation
image before retiring pending files. A verified later generation is remembered
even if the caller declines to commit. The writer lease ends with the
transaction, and continuity never retains the body. This does not prove
ancestry of an unseen higher generation or detect rollback across restarts.

`Body::encoded` takes a repeatable encoder of the same immutable state. The
store writes and hashes the body with bounded, zeroizing scratch space, rejects
a wrong length before publication, then replays the encoder for exact readback.
An unadmitted submission returns its body to the caller.

`fixed_rows::Image` retains the committed bytes of a public catalog and can
stream one header or row edit through `Body`. Insertions reserve growth before
submission. The caller validates its format and installs the edit only after
checking the original commit receipt.

## Namespaces and format

| Namespace | Marker | Snapshot | Lock | Outer magic |
| --- | --- | --- | --- | --- |
| Identity | `.identity-rust-store` | `identity.snapshot` | `.identity-rust.lock` | `GNIDST01` |
| Namestore | `.namestore-rust-store` | `namestore.snapshot` | `.namestore-rust.lock` | `GNNMST01` |
| Revocation | `.revocation-rust-store` | `revocation.snapshot` | `.revocation-rust.lock` | `GNREV001` |
| Oidc | `.rest-oidc-rust-store` | `rest-oidc.snapshot` | `.rest-oidc-rust.lock` | `GNOIDC01` |
| Messenger | `.messenger-rust-store` | `messenger.snapshot` | `.messenger-rust.lock` | `GNMSG002` |
| Hostlist | `.hostlist-rust-store` | `hostlist.snapshot` | `.hostlist-rust.lock` | `GNHOST01` |
| Transport | `.transport-rust-monotime-store` | `transport-monotime.snapshot` | `.transport-rust-monotime.lock` | `GNTRNS01` |
| TransportDv | `.transport-rust-dv-store` | `transport-dv.snapshot` | `.transport-rust-dv.lock` | `GNDVST01` |
| TransportTcp | `.tcp-rust-replay-store` | `tcp-replay.snapshot` | `.tcp-rust-replay.lock` | `GNTCPS02` |
| GnsPublication | `.gns-publication-rust-store` | `gns-publication.snapshot` | `.gns-publication-rust.lock` | `GNGNSP01` |
| GnsResolutionExpiry | `.gns-resolution-expiry-rust-store` | `gns-resolution-expiry.snapshot` | `.gns-resolution-expiry-rust.lock` | `GNGNSE01` |

Markers and pending names are fixed per namespace. Known foreign markers are
refused before interpreting private bytes or creating this namespace's lock.
The envelope remains 88 bytes: magic, big-endian generation/body length and a
512-bit checksum over the header prefix and body. The checkpoint cap is 64 MiB,
default 4 MiB. A selected-object namespace has a separate bounded root
directory before the checkpoint. These private formats are independent of C
databases; there is no legacy import, migration or silent reset.

## Selected objects

Messenger uses a root that selects the checkpoint and immutable objects together.
Each object record binds the original publication generation, length and SHA-512
digest. A cut can carry the selection forward, append one object, or replace one
selected object. The backend exclusively creates, seals, verifies and synchronizes
the new object before it can publish the root. It requires a real directory
barrier both before and after a root replacement that selects objects.

Recovery verifies the root before looking up its objects. An object ID is tied to
the original writer lease; reads recheck its selected length and digest. A failed
or uncertain root replacement leaves staged objects for recovery. The backend
retires objects only after it has verified and synchronized the root that no
longer selects them.

The storage worker can read one selected object under that same lease. The read
occupies the worker until its result is consumed and does not advance the root.
Consumers must check the object is still selected before using a delayed result.
An object edit completes with the exact newly selected object ID in its receipt.

## Initialization and transaction contracts

Direct opens require an existing parent; `TransportTcp` additionally requires
a private parent to protect replay-ledger naming authority. Initialization prepares a private sibling
containing the complete flushed marker and writer file, then publishes the whole
directory without replacing an existing entry. Unix holds the writer lock across
the rename. Windows retains an exclusive directory link claim while closing the
staged children for rename and reacquiring the verified original writer lock.
Losing concurrent creators
retire only their own original marker, lock and empty staging directory. Stale
sibling stages are never adopted or recursively removed. Existing unmarked,
malformed or foreign stores are refused unchanged. `GnsPublication` retains its
bounded `initialization-pending/NotReady` response for a missing existing marker.

An existing marked directory without an image reports generation 0 and
`created_directory=false`; service-specific authorities decide whether that is
legal. Original directory, marker, lock and image handles remain pinned and
revalidated. Files must be private, ordinary and single-link. Unix checks the
effective owner/mode; Windows checks the process-user owner and restrictive DACL.
Final symlinks and name-surrogate reparse points are refused.

Commit requires the expected generation, a bounded pending write and an actual
file flush and writer close before replacement. Commit compares the exact header
and body through the retained read-only file. Recovery rechecks the original
header after sync and verifies the entire body against its checksum. Contiguous
recovery reads directly into the returned allocation; streaming recovery uses
8 KiB of erased scratch space. Unix completes
directory synchronization. Windows requests the directory barrier when the
filesystem supports it. Otherwise it flushes the renamed original through a
separate identity-checked handle and reports `DirectorySync::Unavailable`.
Recovery combines its store and parent directory barrier results. An attempted
publication or lost fence reports `Unknown` and permanently stops this writer.
The first cause and independent cleanup error are retained, with any unresolved
original file.

`open_durable` requires synchronized parent and store names on recovery and a
store naming barrier on every commit. A lost barrier after replacement fences
the writer without a commit receipt. `open_durable_under` also prepares missing
parents below a provisioned root and synchronizes each existing or created
ancestor name. Traversal uses original directory handles and rejects symlinks
and name surrogates on those edges. The caller supplies a durable root path.
`open_durable_with_provisioning` includes the root itself when its parent
qualifies as a namespace. This lets a service create the root on first use
and reestablish that same naming barrier after an interrupted initialization.

Namespace administration must be serialized by cooperating owners. Linux and
macOS use kernel no-replacement rename; Windows uses captured-handle rename.
FreeBSD serializes cooperating publishers with an independently opened original
parent lock across its destination check and rename. This is not protection
against a hostile same-user namespace racer.

## Ownership and source layout

`backend.rs` holds the store and receipt types. Its `body`, `namespace`,
`initialize`, `open`, `image`, `selection`, `commit` and `failure` modules
separate input ownership, fixed formats, initialization, recovery, envelope
encoding, object selection, publication and errors.
Native syscalls and filesystem-specific behavior belong in `gnunet-native`.

Canceling a wait preserves the original job/channel/cursor. Shutdown closes
admissions, drains completions and joins the original thread. An admitted
filesystem syscall cannot be force-canceled; emergency worker Drop also joins.
The kernel may block, and file Drop supplies no separate close-error receipt.
