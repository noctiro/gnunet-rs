# FS host API

## Repository and output

`gnunet-fs-host` connects the official content/directory core to native storage. `BlockSource` and `BlockSink` separate retrieval/storage from encoding and
authentication. `Repository` stores raw ciphertext+tag blocks by query hash,
anchors directory descriptors, refuses object symlinks and commits immutable
objects without replacement. Create its root under an existing parent directory.
The shared repository uses descriptor-relative Unix or original-object Windows
operations. `Insert::{Created,Existing}` carries `Retention`; filesystem inserts
report file synchronization independently of `DirectorySync`. Windows directory
barriers report `Unavailable`. `CleanupAfterCommit` retains the successful
retention and the independent cleanup error. Failed publication or later
identity/barrier checks preserve an uncertain outcome.
Callers serialize stored-object mutation and administrative shard replacement or
removal. Ordinary concurrent immutable insertions use exclusive temporaries and
no-replace publication; the selected root may be renamed without redirecting it.

Reuse `Buffers` across imports and reads. Block/frontier buffers are bounded by
protocol geometry; record/decompression storage grows only when parsing needs it. `publish_directory` reads the prepared layout directly into block-sized buffers,
using logarithmic record lookup rather than allocating the entire directory. `visit_directory` lends authenticated parent entries to a recursive owner. Controlled operations sample cancellation between blocks.

`OutputDir` holds an existing output directory by its original Unix or Windows
handle. It validates relative names before opening parents without following
symlinks. Atomic output authenticates the requested content in a private temporary
file and syncs it before linking the final name without replacement. A separate
staging directory must be on the final parent's volume before temporary creation.
A known final commit and a cleanup failure remain distinct.
`ReadFile::directory_sync` records actual file synchronization and final-name
verification while preserving an unavailable directory barrier separately.
`CommitStage::FileSynchronized` carries that observation for artifact and error
reports. Windows rejects DOS device names, alternate streams and trailing
periods/spaces under its [native naming contract](https://learn.microsoft.com/windows/win32/fileio/naming-a-file).
Native temporary names have eight decimal digits to avoid case
folding and generated DOS short-name aliases; an equal final name is skipped.

`FileIdentity` retains complete platform-tagged fields, including Windows'
128-bit file ID. These observations do not authorize cleanup without the held
original or task-owner proof. Local task event version 3 and catalog format
`FSJCAT02` store complete identities and file/directory synchronization separately;
superseded formats are refused. GNUnet content, URI and IPC formats are unchanged.

The SDK feature is `official-fs`. The local CLI exposes `fs import`, `fs cat`,
`fs export`, `fs ls` and `fs pack`; these operate on the explicitly selected
repository.

## Service client

Enable the host `service` feature (SDK `official-fs-client`) for `ipc::Client`. It runs one FS service operation on a dedicated CLIENT connection: keyword
or D/I block search, LOC signing, index registration/listing and unindexing. Supply an `EndpointSource`, borrowed `Instance`, official `Request`, resource
limits and one absolute deadline from `source.clock()`. Call `drive()` until an
accepted event or terminal result. Received blocks remain encrypted; pass them
to the content reader to authenticate/decrypt their file tree.

The shared channel owns native connection selection and framing. Accepted
large replies transfer their original receive buffer into the event. Small
replies use reusable receive storage and reserve an owned copy before acceptance.
Partial reads and writes survive dropped drive futures and observation
timeouts. Cancellation closes the dedicated MQ; a partially written index mutation
retains its uncertain outcome. Search reconnection keeps the original query,
deadline and bounded local deduplication set. A newly accepted query-bound
block resets the delay for a future reconnect. The default RecentWindow policy
works around the pinned C service's continuation merge condition; Continued
supports the complete official wire form when the service merges it correctly. Search silence has no completion or not-found meaning. Index acknowledgements
do not assert durable datastore publication.

## Downloads and ranges

Create a `network::DownloadRequest` from the original FS endpoint, selected
content and operation options. Pass the output, optional cache and control
callback to the download operation; constructing the request does no I/O.

`Buffers::download` retrieves each D/I block, authenticates its complete
root-bound file tree and writes through AsyncWrite. It can read/populate a
verified local block cache. One source-clock deadline covers blocks, reconnects,
writer backpressure and flush. Queries reuse a dedicated MQ with a caller-selected
rotation bound; delayed replies are routed by their ciphertext query.
The sibling window takes ownership of large replies in place and releases each
block after its last matching leaf is read. Caller control remains observable
during pending source reads, destination writes and flushes. Continue retains
the original future and its partial cursor. Cancel
stops further polling and can leave an accepted prefix or unfinished flush;
reported progress counts only complete chunk deliveries.

Finite transfers derive a native deadline when the operation starts. An outer
native deadline can only shorten it. Tree and durable runs apply one deadline
to setup, revalidation and child work. Manifests omit process-local deadlines;
a resumed run uses the caller's new deadline. `FOREVER` leaves the native bound
unset unless the caller supplies one. Synchronous filesystem and callback work
cannot be preempted.

`OutputDir::download_file` commits through the same anchored output path as a
local read. Dropping the transfer closes its MQ and removes its temporary file.

`OutputDir::download_resumable` owns the selected filename and uses the GNUnet
partial-file layout. Data blocks occupy their plaintext offsets and
index blocks follow the rounded data extent. The original anchored file is locked,
and each reused block is checked against the expected CHK before use. A complete
existing file can be authenticated from plaintext alone. On success the file is
truncated to its exact plaintext length and synced. `IncompleteOutput` controls
whether a stopped transfer keeps or removes its eligible incomplete output.

`Buffers::download_range_to` retrieves only the selected data leaves and their
necessary index ancestors through the same native lookup and verified cache. Its asynchronous `network::range::RangeSink` borrows each `VerifiedChunk`, with
the original absolute file range, until that chunk's future completes. A sink
can write at those coordinates. `Buffers::download_range` instead concatenates
the selected plaintext at an `AsyncWrite` cursor and flushes once; it does not
create a sparse full-size file or make a durable-output claim. Both APIs are
available with `service`, without requiring publication or server features.

For range downloads, pass a borrowed `network::range::Request` as the input to
`DownloadRequest`. The range request holds the half-open file coordinates and a
CHK or a `DownloadContent` with a metadata hint. Use `network::range::Options`
for the policy, including the original native deadline captured before clock/setup
work. The same bounds cover
cache, query, sink backpressure and finish; neither is renewed for a block. Reversed or out-of-file
ranges are rejected. Existing whole-content admission limits still apply, and
the implementation reuses protocol-sized block buffers and bounded key storage. The ordinary CLI remains an entire-file download interface.

Successful `ReadRange::completion` is `Completion::Verified(VerifiedRange)` after
the selected tree authenticates and the sink accepts every chunk and finishes. This proves the selected range, without certifying unselected leaves or becoming
a `VerifiedFile`. A valid empty selection in a nonempty file returns
`Completion::EmptySelection` after checking the original deadline, with no
authentication proof, network/cache operation or sink call. Empty content selected as `0..0` still
requires its root block and normal sink completion.

Failures retain authenticated work separately from complete delivered
chunks and bytes. `Report::pending_delivery` identifies the original chunk whose
sink may have written a prefix before error/cancellation. A real `VerifiedRange`
survives a later cache or sink-finish failure; it does not establish output
completion. The original lookup is closed before returning. Dropping an
unfinished transfer also drops that owner, with no zero-output guarantee. Individual synchronous cache or sink calls cannot be forcibly interrupted while
blocked; the original hard bound is checked before subsequent polls.

## Probes

`Buffers::probe` retrieves one canonical data leaf and only its necessary index
path using the same native lookup, deadline and cancellation owner. It returns a
private native `Observed` containing an authenticated `VerifiedRange`, actual
write/work counts, one original bounded reply and accepted elapsed samples. It uses neither cache nor output and never returns a whole-file receipt. Explicit
empty leaf0 authenticates the empty root. `sample_leaf` uses bounded
rejection sampling over all leaves, including a partial tail. This differs
from the pinned C client's floor-based sampling heuristic, without changing the
SEARCH message or introducing internal C probe flags into the protocol.

`search::Session::begin_probe` binds a visible CHK/LOC result to one detached
single-use ticket, preserving its anonymity, loopback choice, signed LOC peer
and original source clock. `Probe::run` produces the private completion;
`finish_probe` consumes it into only that result/revision's observation book and
returns the full original native outcome. Foreign or stale completions are
returned intact. Result IDs carry a private session stamp. Books are allocated
lazily and charged to the retained-state budget; different results can be driven
concurrently without borrowing Session throughout I/O. Rank is `2*successes-trials`
and certainty is trials. A written query reaching its deadline is an
inconclusive trial. Setup deadlines, cancellation and typed errors are separate. These are in-memory observations; replaying a search WAL creates no fresh probe
or availability claim. `forget_probe` only invalidates local accounting after caller drops/stops
its detached future; it does not claim to close another live native owner. The CLI exposes `fs probe <fs-socket> <CHK-or-LOC> [timeout-seconds] [leaf-ordinal]`.

`search::automatic::Automatic` owns the original Session, schedules visible
CHK/LOC results incrementally, and multiplexes bounded original probe futures
fairly with search progress. It uses no hidden task, output/cache or replacement
Resolver. Buffers are allocated lazily and reused. Stop cancels and drains the
original probes and search MQs, preserving each native result and independent
cleanup error.

## Downloads from search results

`search::Session::begin_download` accepts a visible CHK or signed LOC result
from that session. For LOC, it binds the download to the signed peer. CHK uses
untargeted lookup. The caller supplies anonymity, local-only policy, limits and
the download deadline. One ticket or running transfer owns a result's download
slot. The search, probes and downloads derive their connections from the same
endpoint selector and use the same clock.

An active probe for the selected result is asked to retire. Admission returns
`WouldBlock` until the original probe has settled; an automatic driver does this
as it advances. Unrelated probes continue. The admitted ticket retains the
accepted metadata and a separate transfer deadline. Stopping or dropping the
search detaches the transfer; dropping the ticket or transfer releases the slot.

`Download` writes a whole file, a selected range, an atomic file at a caller
path, or a directory tree with caller-selected `TreeDownloadLimits`. Search
metadata does not authorize output paths. An eligible `FULL_DATA` hint is used
only after matching the complete CHK; invalid hints fall back to cache or FS
queries. Recursive SKS selection uses the selected result's content hint while
the verified parent directory still owns the child's path and kind.

For a durable search, `search::task::Task::run_with_downloads` lends the
association journal at each callback. A visible CHK or LOC result offers a
stable key and a selection. Use `Downloads::create` with the selection and a
caller-chosen task directory, destination and transfer policy. The child journal
preserves that result's original metadata and transfer state. Open or run the
child separately with a caller-owned output directory, endpoint and deadline.
`Task::downloads` exposes the same association operations between runs.

When a search resumes, `Event::Restored` exposes the key after reauthenticating
the signed observations. `Downloads::open` checks the original directory, child
task ID and manifest before repairing its journal. Opening does not copy result
metadata; the original snapshot is available through `durable::Manifest::search_metadata`.
One child occupies the slot through pause and completion. Durable cancellation
of the child releases the slot when it is next opened through the search.
Cancelling the search releases its links and leaves the downloads standalone.
`Downloads::linked` and `detach` also let the caller explicitly release an exact
link, including when the child directory is unavailable.

The child manifest is committed before linking it from the search. If the link
write fails, the standalone child remains at its selected path. After reopening
the search to resolve any uncertain write, `Downloads::register` can register
the same child without starting a new transfer.

## Private task storage

`durable::store::Store` owns bounded, checksummed records and one physical
exclusive writer lock. Creation and reopen qualify private directories and
single-link lock/WAL files, using complete native identities. Each mutation
revalidates the original objects and selected directory entries. A registered
directory identity is checked before lock acquisition or recovery. Native entropy
supplies task IDs; no network format or path encoding is inferred from those IDs.

Recovery checks complete record framing and checksums, repairs only a qualified
incomplete tail and refuses complete corruption. Ambiguous appends fence the
original writer. Positional reads preserve its append cursor. These algorithms
are shared on Unix and Windows; native locks, ACLs and file access remain below
the storage layer. Windows lock files are not data channels while locked.

WAL synchronization and naming durability are separate observations.
`Store::directory_sync` retains the combined root/parent barrier: synchronized
only when both barriers actually succeeded, otherwise `Unavailable`. Windows
still synchronizes actual file contents and reports unavailable directory
barriers. Local path serialization preserves native spellings; peer filenames
require valid UTF-8 on Windows before output path validation.
Download, search and probe tasks expose the same observation through
`storage_directory_sync`, independently of output publication receipts.

## Task catalog and probe history

The task catalog and worker use `network` and `extraction`; standalone probes
and their durable history use `service`.

`jobs::catalog` registers original download, search, probe, unindex and prepared-publication
tasks, their random task identities, captured directory identities and bounded
scheduling policies. It reuses the private task WAL and exclusive writer fence. Discovery lists registered intent without pretending a stored status is live. Execution opens the original typed task with its expected directory identity
checked before lock/WAL recovery, then checks the task identity. Download
parents/caches use captured directory FDs; managed graph bindings are checked
against the opened graph. No catalog record can clear a task's native
Unknown, refusal, cancellation or uncertain local append.

`jobs::Worker` grows scheduling storage as enabled tasks are admitted within the
configured limits. Tasks sharing a managed graph wait in FIFO order without
occupying run slots. `suspend` refuses running tasks and persists disablement
before removing a scheduled task. Suspending the graph's ready successor
advances the next waiter. Callers drive `next` to receive each typed outcome.
Quotas pause the original run; a safely settled pause or deadline may be
rescheduled after the configured delay. Failures stop repetition for that entry.
Stop or coordinator failure prevents new dispatch and drains active runs before
returning the first coordinator error. Scheduling failure preserves the original
outcome, including accepted replies and Unknown. Dropping an undrained worker
leaves interrupted task history; callers must drain it to settle a pause.

The CLI exposes `fs jobs-create`, `jobs-add`, `jobs-list`, `jobs-enable` and
`jobs-run`. Each worker run uses a finite dispatch budget and bounded concurrency;
SIGINT/SIGTERM request cooperative drain. Individual job failures are events,
and a coordinator failure exits nonzero after draining. The registry and queue
are local to this host.

`probe_task::Task` persists original intent and terminal observations under an
exclusive WAL owner. Each terminal binds the random TaskID, manifest hash and
original Attempt, retains its authenticated-prefix FS frames and keeps
native failure/caller intent/local recording failure independent. Reopen
reauthenticates historical paths; it never reconstructs a native `Observed` or
restores historical success into a fresh Session Book. A private original receipt
can record exactly its original terminal after a local WAL failure, without a
new socket. Abandoning interrupted read-only intent counts no availability trial.

`automatic::Persistence` binds child tasks to immutable original root query
inputs, anonymity/loopback policy, canonical result URI and namespace query
scope. Ephemeral ResultId indexes are never persistent identities. The same
causal probe completes the original Session Book and independent task WAL; a WAL
failure retains both the native result and original recording receipt. Child
tasks are created/opened beneath the original set directory FD. Registration
and history have explicit bounds; no all-result transcript cache is retained. `fs search-probe` exposes this automatic/persistent composition, while
`fs probe-task-*` and the fourth jobs kind expose standalone observation tasks.

## Storage and publication

Enable `network` (SDK `official-fs-network`) for `Buffers::store_file`. It consumes
an idle dedicated native DATASTORE client, streams full D/I insertion, checks EOF
before the final root PUT, and counts only accepted store replies. Optional
reservations use exact tree byte/entry budgets. No possibly processed PUT is
automatically replayed: duplicates can add priority and replication scores. `StoredFile` preserves known acceptance when reservation cleanup fails. It makes
no new-vs-existing, durable-backend or remote-replication claim.

`Buffers::store_indexed_file` hashes the original descriptor, obtains a real
FS index acknowledgement, and reuses the streaming encoder for type6 leaves and
normal IBLOCKs. Reservations count descriptor/IBLOCK bytes. A second
whole-file hash, EOF and descriptor/path metadata checks precede the final root
PUT. Registration certainty and acknowledged storage progress remain separate;
failure never automatically unindexes a possibly preexisting registration.

`network::ublock` adds keyword and caller-keyed namespace publication through
type9 PUTs. KSK terms retain order and multiplicity, including repeated
weighted terms; mandatory markers affect search only. URI, update label and
caller-selected metadata are sealed through the existing artifact core. Reused
buffers hold one record/label at a time. Exact prior ACKs, failed input index and
uncertain writes survive failure; weighted PUTs are never automatically retried.

## Namespace keys and graph

`namespace::key::KeyFile` creates and opens ordinary raw32 Ed25519 namespace
seeds. Exclusive creation uses private permissions, original parent/file
identities and file synchronization. `directory_sync` separately reports the
actual [parent naming barrier](../native-std/API.md#anchored-filesystem-operations)
observed at creation. Typed failures retain creation, file synchronization,
naming observations and original native errors; failures never delete or replace keys. Loaded
signers and temporary seed/fingerprint storage zeroize on drop. Before managed
publication, complete seed re-read and native name/permission/stamp checks
revalidate the original selected authority. Files must be private and single-link;
Unix seeds also require owner-readable, nonexecutable data permissions.
Key bytes never enter the graph WAL
or diagnostic formatting.

`namespace::graph::Graph` durably binds one private locked WAL to the public
namespace. It retains exact identifier/update bytes, canonical target URI and
strictly validated selected metadata, including repeated publications under one
identifier. Metadata/URI payloads stay in the WAL and one reusable record buffer;
reads verify the original accepted digest and can return storage errors. The graph retains bounded unique labels, edges and
per-label links provide O(k) child enumeration. Iterative SCC traversal uses
bounded workspace without recursion proportional to graph depth. `roots()`
returns source-component record IDs for a minimum reachable cover. Use
`record_identifier(id)` and `children(identifier)` to enumerate metadata IDs,
then `record(id)?` to read each checked body before following updates. `component_roots()` exposes representatives of all SCCs. This distinguishes the
official header's SCC wording from the pinned C chain test's reachable roots. No C-internal tree IDs or private persistence layout are reproduced.

`namespace::Publication` groups the identifier, update, target URI and selected
metadata for immediate and durable namespace publications.
`Buffers::store_managed_namespace` combines this input with the key and graph
owners. It validates the graph binding, metadata and WAL budget before any PUT.
Actual nonnegative PUT STATUS
acceptance permits the graph append. Zero means already present; duplicate PUTs
can still add priority/replication, so zero never authorizes replay. An independent MQ cleanup failure keeps its original
acceptance and does not suppress the graph record. A post-ACK graph failure
returns both the original publication receipt and `AcceptedPending`; its
explicit `record` retry touches only the original graph. Reopening and finding
that exact original record confirms it without another append or weighted PUT.

The update parameter is `Option<&[u8]>`: None makes no local graph record;
Some(empty) retains an empty update. Both encode the same empty wire update,
which remote search does not follow. The local graph can still link an empty
update to a published empty identifier. The graph writes the selected metadata
directly into its retained WAL record. The wire block uses the same selection,
and the publication result retains its report. This differs from C's private
graph copy of the caller's complete, potentially unpublished metadata container.
All four valid target URI
variants remain available.

These are immediate publications. A process crash after ACK and before graph
append can leave a missing graph record; the in-memory pending receipt is not a
persistent publication task or an automatic replay authorization. Use a
[managed task](#task-catalog-and-probe-history) to schedule durable work.

Persistent managed namespace tasks recover graph bookkeeping once the original
ACK is durable in the task WAL. Preparation seals the genuine signed UBLOCK and
records the selected original graph identity;
it performs no native PUT or graph append. The private graph schema stores a
stable task origin. Its O(1) origin index confirms one exact original graph body
without consuming a new record, including when the graph has reached its record
quota. Two independently prepared tasks with identical content remain two
publications; preparation does not reserve a graph row number. Conflicting reuse
of an origin or a different graph identity refuses rather than merging records.

`Task::create_managed_namespace` retains `Option<&[u8]>`: None is untracked and
Some(empty) requires a graph entry, while both preserve the same empty official
wire update. After successful preparation neither execution nor local recovery
needs the seed file. `run_managed` reauthenticates the signed payload and
original request/reply history, preflights the original graph before any new PUT,
then records native acceptance before graph bookkeeping. A tracked task
cannot report Complete without its graph fact and current exact graph confirmation. PUT quotas or caller stops can pause after a ACK and before graph work.

`record_namespace_graph` performs explicit local reconciliation with no service
endpoint, native client or runtime deadline. It requires the original ACK
prefix; Unknown or a receipt-less PUT intent cannot use graph/readback as a
substitute. A graph failure retains the original native result; graph success
followed by task WAL failure retains an private `GraphResult`. Its `record`
method admits only that original task fact, without another graph append or PUT. On restart, exact task-origin/body confirmation resolves the local graph bookkeeping
without repeating the weighted publication. Historical graph facts, this-run graph
verification and a newly appended graph row are reported separately. Graph-only
reconciliation after cancellation preserves Cancelled and cannot start fresh PUTs;
cancellation itself never creates a graph entry.

The CLI exposes `namespace-create <new-key-file> <new-graph-directory>`,
`namespace-list <key-file> <graph-directory> [identifier]`, and
`namespace-publish <datastore-socket> <key-file> <graph-directory> <identifier>
<target-URI> [--update identifier] [--timeout seconds]` under `fs`. Omitting --update selects None; an empty quoted value selects Some(empty). Root listing emits every publication under each chosen entry label.

## Search

`search::Session` opens keyword/namespace queries from the caller's endpoint
selector. It authenticates/decrypts UBLOCKs, intersects mandatory matches, counts
optional support and merges metadata. Signed namespace update identifiers create
bounded same-namespace follow-up queries; graph reuse prevents cycles from
spawning unlimited connections. Search opts into source-absolute-time UBLOCK
expiry filtering before raw seen commitment. D/I expiry policy remains unchanged. `fs search <fs-socket> <KSK-or-SKS-URI> [timeout-seconds] [max-visible-results]`
streams authenticated results, metadata and update provenance. The same
ordinary command also accepts `fs search <fs-socket> <keyword>...`, preserving shell
argument boundaries, or `--keywords '<text>'` for balanced-quote/whitespace grouping. An initial plus before quote removal makes a keyword mandatory; all percent and
non-ASCII bytes remain literal. Keyword mode selects `--timeout seconds` and
`--max-visible-results count`; URI mode retains its positional numeric options. Use `--` before literal arguments beginning with a minus. Optional empty terms or
quoted optional leading-plus terms remain queries even though the official
KSK URI grammar has no faithful serialization; the start event then has a null
query URI. All paths use the original Session, bounds, result and cleanup owners. Deadline or result quota stops caller observation and closes the original queries; a
quiet search never becomes a not-found or whole-network completion claim. Native
I/O progress is counted without flooding result output. This CLI is immediate;
persistent searches use the explicit task API below.

A finite Session captures one native allowance before source-clock registration.
Initial queries, namespace updates and reconnects share that target; a stalled
source clock cannot renew it. Preparing a Session requires no Tokio runtime;
its native timer is installed on first poll. Historical replay and completed
detached probes preserve the greatest actual UTC observation independently of
that live target. Expiry closes every original query MQ while keeping accepted
results and completed probe observations available. Already detached probes keep
their own lifetime; expiry prevents admission of new tickets.

`search::Session::drive_staged` prepares a genuinely authenticated advertisement
without changing aggregate results or the update graph. `observation` borrows its
original native ciphertext, query binding, expiry and observation time;
`accept_staged` checks the same original lifetime before aggregation or update
query creation, including after a caller's journal write. A deadline retains the
durable raw record for explicit replay without accepting a late live result.
Ordinary `drive` is a thin stage/accept composition. One bounded decoded artifact can be retained separately
from accepted result storage. Resource refusal keeps the original native frame
for explicit retry, rather than asking the service to send it again.

`search::task::Task` persists the immutable query and complete numeric policy
in the private locked Store. It records each keyword's exact label and separate
mandatory flag in order, or the namespace key and literal identifier. A
faithful KSK/SKS bookmark is available as a display value when representable.
Opening/status performs structural history
checks only and opens no runtime/query. Each explicit run supplies an endpoint
and a fresh finite UTC-source deadline. The original deadline and native lifetime
tokens are not persisted. A mutable run borrow excludes concurrent writers;
control and progress need no per-block state mutex.

The task copies each authenticated observation into the reusable WAL frame and
syncs it before aggregate admission or a caller result event. It does not stage
a second encoded block. Raw records and aggregate summaries are
separate: a recorded observation can still encounter a later resource, semantic
or query setup refusal. Resume reauthenticates the complete signed UBLOCK and
reconstructs query labels, lookup keys, namespace bindings, mandatory
matches, metadata and update children through the same Session. It never restores
an aggregate result from a trusted projection or forges a native Received token. Only raw WAL spans and small record indices are retained, without another copy
of every ciphertext body. Repeated advertisements already matched in the rebuilt
Session do not append duplicate result observations.

Historical expiry/time fields are local observation facts, not signed UBLOCK
fields. The native expiry rule rejects expiration earlier than the original
observation; equality is allowed. Reauthentication can therefore retain an
originally valid historical result after its advertised expiry. It does not
claim current freshness or availability. The reconstructed query graph is
created before live I/O; only visible historical results are emitted as restored,
while mandatory-pending records remain available for later complementary hits. A fresh source clock which regresses behind retained observations is refused
before live work. Strict signature/URI/metadata refusal remains distinct from an
authenticated advertisement rejected by aggregate policy.

Pause/cancel intent is synced before original MQ retirement; a settled phase is
written only after retirement succeeds. Deadline and visible-result quotas pause
caller observation and never mean search completion or absence. Independent
query failures, native retirement, original deadline and state-write errors are
retained separately. Dropping the run future closes its owned native Session but
writes no settled phase: reopened Running history is interrupted. Cancelled
searches retain their records and cannot implicitly continue. Idle cancellation
starts no query. Status distinguishes complete raw records from the last
historical aggregate summary, which can lag a raw tail. A partial/zero replay
pause does not overwrite established historical counts with an empty prefix.

The CLI exposes:

```text
fs search-task-create <new-task-directory> <KSK-or-SKS-URI>
fs search-task-create <new-task-directory> --keywords [--] <keyword>...
fs search-task-run <fs-socket> <task-directory> [timeout-seconds] [new-visible-results-per-run]
fs search-task-status <task-directory>
fs search-task-cancel <task-directory>
```

With `--keywords`, arguments follow the installed `gnunet-search` keyword
grammar, including an initial `+` for mandatory terms and quote removal.
Creation and status output the exact keyword byte lists and flags. URI fields
are null when the official URI grammar cannot represent the query.

During `search-task-run`, Ctrl+C or a supported termination signal requests
a pause. The command continues driving the original task through durable
pause and source retirement, and reports failures from the signal source
alongside any task failure.

The quota counts results first becoming visible during live work, including a
saved partial match completed by a new hit. Historical revalidation does not
consume it. Zero pauses before replay and makes no new result-authentication
claim. Task/status operations require the exclusive writer lock. Numeric
policies remain fixed; exhausting an aggregate bound retains the original raw
facts and reports the refusal, without inventing an empty successful result.
Filesystem/WAL barriers are synchronous; embedding applications choose their
filesystem executor as needed. [The task catalog](#task-catalog-and-probe-history)
can schedule search and availability probe tasks.

The CLI exposes `fs publish <datastore-socket> <file> [timeout-seconds]` and
`fs fetch <fs-socket> <CHK-or-LOC-URI> <new-file> [timeout-seconds]`. The default
300-second deadline and publication metadata are CLI policy, not wire changes.

`Buffers::store_directory` streams a prepared official directory plan through the
same acknowledged publisher. `download_directory` and ordinary file download
share one authenticated transfer loop and native Lookup owner; its lending
callback receives source-bound entries without buffering the directory payload.

## Directory trees

`input_tree::InputDir` anchors a selected source handle on Unix and Windows.
`open_child` accepts one native component and checks its original identity
before and after opening; symlinks, name surrogates and special files refuse.
`open_regular` selects the parent once and applies the same child contract.
Bounded snapshots preserve native names and complete platform identities.
Windows protocol metadata requires Unicode names; local WTF-8 is never emitted
as network text. Publication journals and the automatic-sharing catalog bind
the original local source fingerprints and reject superseded private formats.

The recursive publisher opens children through no-follow native calls,
refuses symlinks/special files, and publishes files and directories in postorder.
Directory MIME and protocol basename metadata reference only acknowledged CHKs.
The publisher reuses encoding buffers across dedicated per-object DATASTORE
clients. The live stack retains bounded names and metadata. A shared directory
workspace holds URI prefixes and placement slots; limits charge complete wire records.
Whole-tree byte, depth and entry budgets apply before admitting work. Completed
object events let a caller explicitly journal receipts. Failures retain the exact
current ACK prefix, prior complete objects and original cause without rollback.

Per-file descriptor observations and a final bounded stat walk detect source
changes. This final walk can fail after root acceptance, which remains reported. It is not an atomic filesystem snapshot. Native directory/stat calls can block;
embedders should run them on their filesystem worker when required by the executor.

`OutputDir::download_tree` uses the pure retained Walk for every source-bound
entry and each original attempt. Distinct paths sharing content are all emitted;
ancestor cycles, unsafe names, collisions and existing targets are refused. Missing names use stable entry offsets; official directory trailing-slash markers
are accepted. Each complete parent is authenticated/parsed before child output. Optional inline data is re-encoded and compared against its whole CHK before
local FileReader consumption; bad hints fall back to retrieval. SKS children
use authenticated native namespace search, selecting the first observed CHK/LOC;
LOC targets remain specific to the corresponding object. One deadline covers the
whole tree. Known outputs survive failure/cancel; active temporary cleanup and
the original control interruption remain independently visible. Final naming
barrier failure may leave the reported path present for reconciliation.

`OutputDir::download_tree_resumable` reopens output directories and applies the
resumable file owner to each authenticated file. Directory membership is
verified on every invocation. Completed files are reauthenticated in place.
File and request parallelism share the same bounds as immediate extraction.
Both extraction modes use `TreeDownloadOptions` as the `DownloadRequest` policy.

`IndexedDestination::for_path` selects the official `.gnd` layout.
`OutputDir::download_tree_indexed_resumable` opens that destination's parent
and retains the authenticated directory bytes at the selected index path.
Use `IndexedDestination::for_path_creating_parents` to allow missing parents
of the caller-selected path to be created through an open directory handle.
`album.gnd` extracts into `album/`; `album/.gnd` keeps the index inside it.
Each nested directory reserves both its index and extraction name before its
contents are processed. Reopening an index reauthenticates it before reuse.

`Buffers::store_indexed_tree` shares the same source traversal/planner and accepts
an explicit named source root plus FS and DATASTORE endpoints. The canonical root
must match the original directory descriptor; every ordinary file then uses the
existing indexed-file owner for IndexStart and type6 leaves. Generated
directories remain full D/I insertions. Admission caps the indexed owner's newly
sampled file size to the original tree budget before any registration or PUT.

Indexed-file count includes every acknowledged source path, even when identical
contents share one file ID and the service retains its older registered path. No new-registration ownership or automatic Unindex rollback is inferred. Exact accepted descriptor bytes have their own whole-tree budget and accounting;
computed ciphertext remains separate work. Events retain file IDs, and
typed failures preserve registration certainty, partial ACKs and both independent
index-MQ/DATASTORE cleanup outcomes. The original source must stay accessible to
the FS service for subsequent on-demand reads.

The CLI exposes `fs publish-tree <datastore-socket> <source-directory>`,
`fs publish-tree-indexed <fs-socket> <datastore-socket> <source-directory>` and
`fs fetch-tree <fs-socket> <directory-CHK-or-LOC-URI> <new-directory>`, with the same
optional deadline policy. These are immediate jobs. Native byte metadata is retained;
the local filesystem may refuse names it cannot represent (for example non-UTF-8
names on APFS), yielding its I/O error without lossy renaming.

`durable::Task` adds explicit persisted directory and regular-file downloads under `service`. The immutable manifest retains the original CHK/LOC, native output name and
resource policy. Each run requires the selected parent descriptor, endpoint,
cache and a fresh finite source-clock deadline. Opening/status starts no runtime. Local download events use version 3 in the bounded, checksummed, exclusively locked TaskStore WAL;
an uncertain append fences that writer. It does not change GNUnet wire formats. There is no v1 compatibility or migration path.

`Task::create` explicitly selects a directory root. `Task::create_file` takes
`FileOptions`, with the original `DownloadOptions` and an optional absolute
range; absence freezes `0..content.size`. Both CHK and verified LOC roots retain
their original identity, and LOC retains its signed placement peer. A CHK has
no file-type field: directory parse failure never implicitly switches modes. File tasks use the existing selected transfer, authenticated cache, lifecycle,
WAL and download job kind. Pause/restart authenticates each reused encrypted
cache block again; retained byte counts do not mint a proof. A failed original
temporary is retired exactly before a fresh run rebuilds output from the cache.

A range task writes at absolute offsets into a full-size sparse file. Its
`ReadRange` authenticates only the selected interval, including an explicit
`EmptySelection` for zero bytes in a nonempty file. `destination` distinguishes
`SinkCompleted`, `ExistingFileCompared` and `Untouched`; revalidation never
claims a new sink write or finish call. `Outcome.file` and `FileProgress` keep
selected authentication, delivery and naming disposition separate from the
directory walk's whole-file counters. File output uses a task-specific hidden
0700 staging directory in its selected parent, with the same private
owner marker. The WAL binds both original parent and staging identities. Its
temporary and final parents remain separate held descriptors; other entries
in the user's parent do not belong to the task.

Immediate and durable directory extraction share one authenticated traversal/transfer
owner. Resume rebuilds Walk from authenticated parents and compares stable
source/range/path/content bindings. Committed files are opened through original
parent descriptors and fully re-encoded, compared against the complete CHK,
read through the authenticated FileReader and synced again. Existing names,
ledger entries, sizes or timestamps alone cannot authorize completion. Selected
SKS content retains the original signed UBLOCK/update lineage and immutable
CHK/LOC; replay verifies that proof against the parent namespace instead
of querying a potentially changed label. Ordinary search retains no proof copy.

Whole-file and range revalidation use `OutputBinding` for the original path and
identities, and `RevalidationWork` for scratch, cache and limits. Both check the
held file and final name around synchronization. A ctime-only change,
including deferred native unlink bookkeeping, starts one fresh verification;
all identity, content and synchronization checks run again. `source_attempts`
records the attempts in a successful result; its receipt and progress belong
to the final pass. A repeated failure retains the earlier refusal in `previous`.
Content, identity, size or mtime changes, cancellation and uncertain barriers
are not retried. Metadata never substitutes for authenticated bytes.

Exact temporary ownership and commit intent are synced before the final link. Known final commits and exact cleanup are independent facts. After interruption,
a final name matching the original intent inode is fully authenticated before
confirmation; an absent final name permits exact original temporary cleanup and
retry. Foreign/replaced output or unclaimed names require reconciliation and are
retained. Completion scans owned directories for unexpected entries. Output
roots and subdirectories retain private `.gnunet-fs-owner-v1` markers; that name
is reserved by this local extraction policy. Preserve task state and output.

Pause/cancel requests are durable before fresh work stops. Settled outcomes
require original query/output retirement and no unresolved intent or temporary
cleanup. Quiet pending queries observe control without restarting their query or
deadline. A dropped run remains interrupted; it never writes a settled outcome. Cancellation retains completed output. An interrupted CancelRequested task cannot
resume fresh work: explicit `settle_cancel` reconciles only its recorded effects. Historical committed facts remain separate from current-run revalidation. Progress snapshots are constant-time; state updates touch only the affected entry.

The CLI exposes:

```text
fs task-create <new-task-directory> <directory-CHK-or-LOC-URI> <new-output-directory>
fs task-create-file <new-task-directory> <CHK-or-LOC-URI> <new-file> [--offset BYTES] [--length BYTES] [-a|--anonymity LEVEL] [--local-only]
fs task-run <fs-socket> <task-directory> <output-directory> [timeout-seconds] [new-files-per-run]
fs task-status <task-directory>
fs task-cancel <task-directory> <output-directory>
```

`task-run` resumes across processes using `<task-directory>/cache`. Its optional
quota counts newly committed files; historical revalidation does not consume it. Zero requests an immediate settled pause. Omit the quota to finish. `task-status`
reports historical facts and needs the exclusive writer lock to be available. `task-cancel` performs explicit local request/settlement without opening an FS
connection. These commands do not expose remote control of an active writer;
SDK callers use the run callback for cooperative active pause/cancellation.
Filesystem checks and WAL syncs are synchronous; use a filesystem executor when
embedding requires reactor latency isolation. Download recovery never replays
weighted PUTs.

## Publication tasks

Under `network`, `publication::Task` prepares full-file, indexed-file, tree,
KSK and SKS publications before submitting any request. It stores immutable
blocks or signed UBLOCKs beneath the owned task directory. The plan keeps
repeated leaves and keywords as distinct weighted PUTs. Full-file and tree
sources and namespace seeds are no longer needed after preparation; indexed
sources must remain available. Preparation can leave partial local objects.

Run verifies the complete payload and the original request hashes before
submitting anything. Plan size, payload work and WAL bytes have separate
limits. The default plan allows 16,384 PUTs, 8 MiB of plan data and 1 GiB of
ordered payload work. Verification streams one payload at a time. WAL and
spool synchronization are synchronous.

Each PUT intent is journaled before sending. Only a nonnegative STATUS advances
the accepted prefix. `retry_refused` can retry a recorded negative reply; it
cannot retry an unresolved request. `NativeResult::record` reconciles a retained
reply after a WAL failure without another PUT. On reopening, an intent with no
receipt stays unresolved. Pause requires settled requests; cancellation stops
further admission and keeps the accepted and unresolved effects. `status`
reports recorded history. Complete requires verified payloads and the entire
accepted prefix, and confirms local DATASTORE processing.

Use `publication::plan::tree::measure_tree` to compute CHKs without storing
content. Choose `Source::Full` or `Source::Indexed` when creating a tree task;
`Task::create_tree_with_metadata` also takes a metadata provider. Preparation
and runs process files and directories in postorder. Reopening verifies each
file and directory and checks each saved child against the parent entry by name
or by CHK and multiplicity for anonymous entries.

Indexed tasks keep the original canonical path and source identity and store
type 6 descriptors for leaves. Run reconstructs and verifies those blocks
from the original file, rejects missing or changed sources, and rechecks them
before completion. It uses the full local file identity, but on the wire Windows
uses the [official zero device/inode fallback](https://docs.gnunet.org/doxygen/db/d14/structIndexStartMessage.html)
for full hash verification. IPC filenames on Windows must be Unicode.

The separate FS `INDEX_START` ledger requires every registration to be
acknowledged before DATASTORE PUTs. Run keeps accepted registrations without
resending. Only an explicit `IndexFailed` permits a retry. `NativeIndexResult`
can reconcile a retained reply after a WAL failure. Registration uncertainty
stays separate from acknowledged PUTs and never triggers automatic unindexing.

```text
fs publish-task-file <new-taskdir> <source-file>
fs publish-task-indexed <new-taskdir> <source-file>
fs publish-task-tree <new-taskdir> <source-directory>
fs publish-task-tree-indexed <new-taskdir> <source-directory>
fs publish-task-keywords <new-taskdir> <KSK-uri> <target-uri>
fs publish-task-namespace <new-taskdir> <key-file> <identifier> <update-or-empty> <target-uri>
fs publish-task-managed-namespace <new-taskdir> <key-file> <graph-directory> <identifier> <target-uri> [--update label]
fs publish-task-run <datastore-socket> <taskdir> [timeout-seconds] [new-acks-per-run]
fs publish-task-run-indexed <fs-socket> <datastore-socket> <taskdir> [timeout-seconds] [new-acks-per-run]
fs publish-task-run-managed <datastore-socket> <taskdir> <graph-directory> [timeout-seconds] [new-acks-per-run]
fs publish-task-record-graph <taskdir> <graph-directory>
fs publish-task-status <taskdir>
fs publish-task-cancel <taskdir>
fs publish-task-retry-refused <taskdir>
fs publish-task-retry-index-refused <taskdir>
```

The per-run PUT quota counts only new accepted replies. Zero pauses before
verification. Indexed runs require an explicit FS endpoint and count registration
ACKs separately; managed runs require the original graph. One deadline covers
verification, registration and storage in each run. The task holds an exclusive
writer lock; active callers use the callback for cooperative control.

## Service host

Enable `server` (SDK `official-fs-server`) for the Rust FS service. Build
`gnunet_fs::service::Service` over caller-owned client, query and seen buffers;
pass it to `server::Server` with explicit DATASTORE, LOC signer, index and peer
ports. Reply state commits after verification and output admission.
`SEARCH_CONTINUED` assembles matching inputs; a local miss emits no END.

The host settles an admitted DATASTORE, index or signer operation even if its FS
client closes. Late results cannot be delivered to a replacement client.
`server::ports::PilsSigner` verifies the observed peer and purpose 5 signature.

`index::Index` persists bounded filename metadata and keeps the existing path
for duplicate file IDs. Registrations use a streaming hash or the official Unix
filesystem ID and inode fast path; Windows uses the hash. A bounded worker
handles registration, listing, removal and indexed reads. It verifies the
ciphertext query when resolving type 6 data from the held file. `Index::directory_sync`
reports naming synchronization separately from file synchronization. IPC uses
native Unix bytes or Windows UTF-8 filenames.

Malformed descriptors and proven missing or changed source blocks trigger
removal of the exact DATASTORE record. Missing registrations and uncertain
backend failures keep their records. Shutdown settles admitted operations and
joins the index worker.

## Serving and routing

The FS server restarts an interrupted local DATASTORE sweep at UID zero,
retaining the original FS query and verified seen hashes. Only `DATA_END`
completes the local sweep.

`server::PeerRouter` admits replies for the original query and attempt. Held
frames can complete delivery after the provider ends, unless the query itself
retires. Slow output does not stop I/O, timers or cancellation from progressing.
`ProviderFailure` distinguishes operation failures from service failures;
`Pair` and `Deferred` preserve that scope and independent cleanup causes.
Use `NoPeers` for a local-only server. See [service configuration](../../apps/gnunet-service-fs/README.md#configuration)
for installed provider selection and resource limits.

- `server::cadet::Router` issues direct non-anonymous D/I queries on a channel
  bound to the original peer and port. It checks reply type and ciphertext hash,
  and preserves verified positives already retained before expiry. Cancellation
  drains the channel under its original native deadline. If the shared MQ
  stalls, the router retires it and ends other affected routes without replay.
  A full route table returns `Idle` without sending.
- `server::cadet_server::Server` serves `fs-block` with bounded channels and
  native flow control. `source::Datastore` resolves type 6 from the shared weak
  `on_demand_resolver()` and advances a UID only after the previous GET settles.
  Retiring a channel drains its admitted lookup. Lost DATASTORE authority
  withdraws the port and triggers service shutdown; a bad record or file fails
  only its request.
- `server::gap::Router` sends D/I/UBLOCK/ANY GETs and serves through CORE.
  Use `ProtocolState::new` with caller-owned route/privacy storage and choose
  the accounting policy. PEERSTORE and maintenance storage share CORE's clock.
  Positive-anonymity traffic requires matching completed foreign relay writes:
  peer generation, message and block type, and length bind the credit. Partial
  and local writes add no credit. Inbound PUT138 has no anonymity field; its
  provenance stays distinct from local DATASTORE anonymity.
- `server::dht::Router` runs non-anonymous UBLOCK lookup after local lookup.
  Type 9 GET uses replication 5 and `DEMULTIPLEX_EVERYWHERE`. The router matches
  the key to the original GET and verifies the UBLOCK before delivery. A held
  reply backpressures reads while cancellation and other writes progress. STOP
  or retirement of the old MQ settles canceled work within the same deadline.

`Pair::new` selects one route; `Pair::discovery` can keep an independent CORE
request alongside a CADET or DHT request. Each child retains its own deadline
and native cleanup. The shared FS query verifies and deduplicates received
UBLOCKs and cancels both children on client cancellation or D/I completion.
With no eligible CORE peer, GAP holds the unadmitted intent within its route
limit. `input_needed`/`refresh` borrows the active query's current seen list
when a peer attaches or capacity returns. The intent keeps its original serial;
it sends nothing while waiting and cannot reactivate a retired attempt.

The optional GET137 Bloom hint contains a four-byte native nonce followed by
8–32768 power-of-two filter bytes. Small groups use inline storage; the `alloc`
feature permits larger groups within a shared heap budget. Normal sends omit
the hint because the pinned C receiver tests the size of the nonce and filter
together. Local SEARCH IPC instead carries full 64-byte seen hashes.

`server::dht::publication` selects zero-anonymity UBLOCKs from DATASTORE and
publishes type 9 data with replication 5 and `DEMULTIPLEX_EVERYWHERE`. It keeps
one selection or PUT in a 30-second budget; an empty sweep waits five minutes.
Future passes make new selections rather than retrying a possibly exposed PUT.
DHT `Written` reports local transmission only.

`gap::storage` runs cache PUTs and replication selections on a separate bounded
DATASTORE connection. `GET_REPLICATION` preserves the original selected UID,
score and anonymity. Unsolicited writes keep that provenance through the cover
gate and reserve capacity for ordinary query traffic. MigrationStop139 pauses
unsolicited work for the matching peer generation only. An exposed write
without a reply fences further storage admission.

## Unindex tasks

Enable `network` and `extraction` for file-bound unindex. These operations
recover the original keyword selection before deleting matching blocks.

`unindex_task::Task` adds the public persisted unindex lifecycle over the sole
existing `Buffers::unindex_file` pipeline. A private bounded locked WAL records
full source SHA512/size and the original selected keywords before destructive
work, intent before each original REMOVE/FS Unindex, then response facts. Resume rehashes the complete source before old receipt reuse. A settled keyword
selection is skipped as a whole, so recovery cannot choose and delete a second
row after the originally selected row disappeared. Historical receipts and
current STATUS/Unindexed responses remain separate counters and capabilities. An original paired STATUS remains durable progress even when logical
cancellation/deadline or physical retirement returns the run as a failure. That
receipt never changes the original failed run into success.

A positively unsubmitted native request gets its own non-success terminal
record. An admitted unfinished request remains pending and blocks ordinary
resume/worker scheduling. Only explicit `restart_uncertain` can retain that old
request as Unknown and permit a new independently bounded attempt. It issues no
IO and never acknowledges the old request. Cancellation is permanent. Native
failures, replies and independent WAL/cleanup failures remain typed;
returned status clears the live-run marker, and dropped futures retain their
original pending intent. Raw zero REMOVE statuses remain absence/backend-error
ambiguity, including when the local workflow reaches Complete.

The fifth catalog kind opens the same typed task under its original random
identity and physical directory. Its worker run constructs one bounded
DATASTORE client with the same FS clock and captures the native hard before
canonical sampling. Per-run quota counts only current positive/zero STATUS
replies. Original safe Pause/deadline retirement permits another time slice via
the Task's authoritative `resumable`; pending, failed or fenced work is never automatically restarted. An interrupted
run without an unfinished intent can resume through a fresh bounded run because
every destructive admission first records that original intent. A slice must allow the source rehash to
finish before historical receipts can be reused. The CLI provides
`fs unindex-task-{create,run,status,cancel,restart}` and `jobs-add ... unindex`. This adds no GNUnet wire, old-format migration or new dependency.

## Automatic-sharing storage

Catalog snapshots retain an original read-only handle and require unchanged
identity, length, modification/change timestamps and selected directory entry.
Publication synchronizes and closes the staged writer before replacing the
canonical name. Refusals distinguish read-extent changes, held-file metadata
changes, native file policy errors and a name selecting another object.
Diagnostics retain the before/after
metadata and original native error chain. A later name observation only explains
the refusal; it cannot replace the failed check or restore acceptance.

## Metadata and automatic keywords

`publication::auto_prepare::prepare` takes a checked request containing
placement, block options, annotations and limits. Signed placement requires
zero anonymity and can fall back to the original CHK per object. Metadata may
include a verified basename, never the full local path.

Built-in readers use positioned reads within the original file's probe budget.
They extract metadata without raster decoding or scanning whole media payloads.
See the [format readers](src/extraction/formats/) for exact layout support.

| Container or carrier | Metadata |
| --- | --- |
| [HTML](src/extraction/text.rs) | Title, author, description, keywords and subject, in that priority order |
| Audio | ID3 tags |
| JPEG, EXV, TIFF, BigTIFF, PNG, PSD/PSB and JPEG 2000 | Dimensions, comments or EXIF (including supported MakerNotes), IPTC and XMP as carried by the format |
| Camera RAW | Camera identity, image geometry, exposure, GPS and white balance from supported native directories, notes and previews |
| PGF, WebP, GIF and JPEG XL | Container geometry and supported EXIF, XMP or embedded profiles |
| HEIF, AVIF and Canon CR3 | Image geometry and orientation, EXIF/XMP and supported timed metadata; samples are selected by decode time |
| PDF | Version, page count, document information, dates and XMP, subject to document protection |

HTML detection operates on bytes. Only a valid UTF-8 probe prefix contributes
text fields. The first `meta` tag for each supported name takes precedence,
even when it lacks a `content` attribute.

IPTC text is projected into logical UTF-8, with direction and page breaks
preserved where defined. ICC profiles are binary metadata. Nested containers,
decompression and external streams share the file's extraction limits.

### PDF credentials and external streams

The built-in reader opens Standard security revisions 2–6 with the implicit
empty password. A locked document can still contribute its MIME type.
For Adobe public-key protection, attach a `PdfRecipientAuthorization` through
`MetadataSettings::with_pdf_recipient`. The first matching recipient's
extraction permissions apply to document-wide protection. Attachment-only
protection leaves clear document metadata readable.

| Credential | Selection |
| --- | --- |
| `PdfCertificateRecipient::from_der` | X.509 certificate and matching unencrypted PKCS#8 key; the certificate's key usage and algorithm restrictions apply |
| `from_rsa_kem_der` | Generic RSA certificate restricted to RSA-KEM |
| `with_originator_der` | Additional originator certificate for static agreement; changes the public identity used for resumption |
| `PdfKekRecipient` or `PdfPasswordRecipient` | Shared key or password bound to the exact public CMS identifier; choose a new identifier on rotation |

See the [CMS implementation](src/extraction/pdf_recipient/cms.rs) for supported
algorithms and the [recipient API](src/extraction/pdf_recipient.rs) to supply an
opener. Snapshots retain the credential's public identity; reattach matching
authorization before resuming.

`PdfExternalStreams::bind` binds caller-supplied bytes to an exact file
specification key and a held PDF version. Attach the bindings with
`MetadataSettings::with_pdf_external_streams`. The filename or URL is a lookup
key; the reader does not fetch it. Durable snapshots retain supplied bytes and
verify the original PDF identity, version and content digest on reopen.

### Keyword preparation and recovery

A text record with at least three leading UTF-8 characters contributes its full
value, with any MIME family prefix. The UTF-8 profile adds a lowercase,
canonically decomposed variant. Only the first original basename supplies extra
tokens and bracketed phrases. Labels that exceed the byte limit fail
preparation; embedded quotes and a literal leading plus stay in the label.

The preparation worker is joined on cancellation or deadline. Publication
then runs the original content and per-object keyword tasks under the same
service clock and deadline. Success requires verified payloads and completion
of all selected tasks; it does not establish network-wide search reachability.

`--state NEWDIR` selects a private task group. The default is a new private
temporary directory. Both are retained and reported. Use the existing task
commands on `content` and `keyword-N` subdirectories. Resume the original task
rather than starting a new one for an unresolved effect.

`Prepared::directory_sync` reports the group-directory barrier separately
from metadata files and task WALs. `Prepared::keywords` retains WAL locks;
`Prepared::metadata` lists files in content postorder with their lengths and
SHA-512 digests. `RootMetadata::RetainWire` returns the root bytes for namespace
publication. The caller owns cleanup of an incomplete group.

Recovery verifies the metadata and original WAL bindings before publishing.
`ParkedTask` releases decoded state and replays the retained history on
activation. The original WAL reservation and the current storage limit both
apply; recovery uses the stored format limits and current per-object byte cap.

### Standard metadata provider

`extraction::MetadataSettings` selects the builtin readers or an explicitly
configured libextractor provider. Construction does not load a library.
Without an extractor configuration, publication uses the builtin readers.
An explicit plugin list requires a native library; unavailable plugins do not
silently select the builtin profile. Setting `[fs] EXTRACTORS = -` disables
format probing but keeps filename keywords. The CLI's `-D` also disables
automatic keywords; explicit root keywords remain available.

`auto_prepare::prepare`, simulation and `gnunet-publish -e` use the same
descriptor-based scan. Before encoding, a directory with at least two children
copies metadata and takes keywords present in a strict majority of its direct
children. Promoted keywords are removed from the children; their metadata stays.
This runs from the leaves to the root. Encoding matches each selected relative
path to its descriptor's type, identity, size and change timestamps and rejects
a changed tree. The saved keyword tasks use the resulting selections.

The worker reads each held file through the [native provider](../extractor-std/README.md#original-file-inputs).
It reserves the smaller of the configured raw-output budget and the remaining
tree memory for that file. Every callback, including a duplicate, counts toward
the native limits. Exceeding a native limit fails the extraction instead of
returning a prefix. The worker closes the provider on success, failure and
cancellation; independent source-restoration or close errors remain observable.

Published metadata has separate limits for distinct items and serialized bytes.
Records with the same type and complete data bytes keep the first plugin and
MIME; a later record can supply a missing MIME or upgrade C string to UTF-8.
Duplicates can therefore enrich a full set without another slot. Native and
base filename records (types 2 and 180) are discarded; the publisher creates
type 180 from the verified basename. `MetadataArtifact::provider` records
whether native callbacks were observed.

Use `extraction::ManualMetadata` and `MetadataSettings::with_manual` for
explicit annotations. `gnunet-publish -m TYPE:VALUE` accepts canonical GNU
libextractor names (types 0–293) and names from its active libextractor translation
catalog. Where names overlap, the highest type number wins. An unknown name
stores the entire argument under type 45. Values use NUL-terminated UTF-8,
the `<gnunet>` origin and `text/plain`. GNUnet compares a filename with the
stored bytes before replacing backslashes with slashes on insertion.

Explicit metadata is merged into the root after automatic keyword selection.
With `-E`, each object's publication date is then updated using GNUnet's local
calendar text, the `<gnunet>` origin and `text/plain`. If several publication
dates exist, only the first in decreasing data-size order is replaced. Neither
manual annotations nor the generated date add search terms. File CHKs cover
file content. Directory CHKs also bind the metadata encoded in the directory;
keyword and namespace records use the resulting target.

Namespace/SKS publication uses the same bounded metadata plan for direct,
managed and prepared tasks. Signing keys, update graphs and observed
write/commit boundaries retain their existing contracts. Installed
`gnunet-publish -u URI` plans the original annotations for the SKS network
record and uses `ManualMetadata::plan_keyword_copy` for KSK. The latter
reverses equal-sized record groups and merges duplicate normalized filenames
using the standard insertion rules. Both plans reuse the same workspaces and
select adaptive compression.

`ManualMetadata::plan` keeps uncompressed v2 output. Its `plan_with_codec`
variant accepts caller-owned plain/coded workspaces, reusable codec state and
the standard `Compression` selection. Full item selection and the same metadata
limits apply; `Always` refuses an unavailable codec or insufficient coded
capacity. The low-level `gnunet-cli fs` record commands expose that selection as
`--metadata-compression never|adaptive|always`, defaulting to `never`. Missing
manual annotations remain absent metadata.

Unindex task creation retains supplied runtime authority for that in-memory
owner. Reopening restores configuration only. `authorize_metadata_from` and
`authorize_native_metadata` explicitly reattach matching current authority before
native reconstruction. Already recorded keyword selections can be reused without
loading a provider. `jobs::Worker::set_native_metadata_authorization` supplies a
runtime capability to future dispatches; catalogs never retain it. Active owners
keep their original capability when future dispatch policy changes.

## Metadata-only inspection

The standalone `extraction` feature exposes `extraction::{Policy, Limits, Error,
MetadataSettings}` without Tokio, CLIENT, DATASTORE or service-runtime production
dependencies. The facade selects it with `official-fs-extraction`. With `network`
also enabled, `publication::auto_prepare::Policy.metadata` configures extraction
separately from the task, WAL and PUT limits.

Builtin extraction, original-handle reads, directory inspection and local
selection snapshots share Unix/Windows code. `MetadataSettings::new` and
`from_snapshot` produce configuration data. Native execution requires a matching
`NativeMetadataAuthorization`, constructed through its unsafe code/ABI trust
boundary and attached with `with_native_authorization`. Clones share that runtime
capability; snapshots omit it. `with_authorization_from` reattaches current matching
authority while preserving recorded settings. Different native path spellings or
plugin options are refused; authority cannot be inferred from a task directory. The optional
[GNU libextractor provider](../extractor-std/README.md) supplies separate native
input lifetimes beneath that code. Windows admits a demand-paged view using
`NativeMetadataLimits::mapped_input_bytes`; explicit borrowed buffers retain the
separate `memory_input_bytes` limit. Local snapshot format `FSMETA04` preserves
both limits, lossless native library paths, bound PDF streams and the selected
PDF recipient's public identity. Resumed extraction reattaches the matching
credential through `with_authorization_from`.

`extraction::inspect_with_metadata` streams an `ExtractedObject`
for each held file/directory descriptor through a caller sink. It shares the
publication extraction kernel, selected provider lifetime, metadata/term policy
and traversal bounds, without creating CHK payloads, publication tasks or a
repository. `InspectionFailure` retains the generated prefix and original
cause, including independent provider close errors. The sink owns its retained
results and must impose its own bound. A mutable tree is not an atomic snapshot. The ordinary CLI exposes this path through `fs extract`.

`inspect_trimmed` returns the same metadata and automatic terms used for
publication. `Policy.max_metadata_items` bounds the initial extraction.
After directory promotion and publisher annotations, each object must fit
`Limits.metadata.max_entries` (up to 256) and its serialized byte limits.
The scan and the final output must each fit `Limits.max_total_metadata_bytes`.
A scan failure reports the extracted prefix. After the scan, counts reflect
the final objects offered to the visitor, including one rejected by the visitor.
