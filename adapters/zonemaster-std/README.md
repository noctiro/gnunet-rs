# ZONEMASTER native composition

## Public interfaces

`Owner::new` + `poll`/`drive` implement the bounded NAMESTORE monitor/full-inventory, normalization, durable expiration reservation, Rust crypto-worker, public DHT-port and private NAMECACHE pipeline. The monitor starts without its own initial inventory; only its SYNC permits an independent inventory to start. Initial record credit is one; additional monitor credit (up to five) and inventory batches (up to 1000) become effective only after the exact original NEXT frame is fully written. Each live stream retains its operation/epoch, first-input/control/initial/native/absolute targets and one opaque zeroizing pending reply. Original cursors are physically closed before loss; replacements start fresh and replay no requests. Full-inventory rounds are paced by relative-lifetime/4 windows and bounded NEXT batches, while monitor updates remain urgent. A bounded version fence prevents an old snapshot row from replacing a newer monitor event; fence pressure actually retires the old inventory before restarting it.

When the monitor disconnects, the owner retires its current inventory cursor.
After the replacement monitor reaches SYNC, it starts a fresh inventory without
waiting for periodic publication. That pass uses the existing credit and
capacity bounds, and only its own END resumes periodic scheduling.
When a transport loss interrupts a live NAMECACHE write or readback, or a
DHT PUT, the owner settles the original operation and queues one new
inventory. Requests coalesce, including failures during an older inventory.
Admission waits for the current inventory to end and for a synchronized
monitor. The monotonic delay starts at the configured retry interval and
doubles on recurring failures up to the larger of that interval and the
control timeout. Fresh rows are read from NAMESTORE and use new reservations;
ambiguous frames are never replayed. Superseded jobs and terminal local
failures do not request reconciliation.

An explicit maintenance-only withdrawal that expires in flight can still
replace the older local block within its original reply budget if the marker
was current during that stream. It does not renew ordinary records or publish
to the DHT. The same monitor and inventory revision fence applies.

With NAMECACHE enabled, a stream row containing private relative TTLs needs a
current NAMESTORE LOOKUP before it can be sealed. The stream owns one reusable
lookup connection to its selected authority and one pending row. The lookup
must return the same ordinary records before the original reply deadline;
maintenance records and synthesized supplemental nicknames do not participate
in that comparison. A changed or deleted row is discarded. The monitor's
original observation fences older work before the lookup, and only actual
stream rows supply publication data. Relative TTLs still start at stream receipt.
With a coherent forward-running clock, a later deletion therefore cannot set a
withdrawal horizon earlier than that row's private expiration.

`material::prepare` converts relative expirations once at original reply receipt, before worker queuing. The owner selects `PublicAndLocal` from an enabled NAMECACHE and `PublicOnly` when NAMECACHE is explicitly disabled. The complete local and OMIT_PRIVATE public views retain their own minimum expirations when both are selected; the persistent authority assigns values only to selected outputs. PublicOnly performs no full local normalization/serialization, retains no unnecessary private RDATA, and signs/encrypts no unused local product. Its refresh minimum comes only from the public projection. A private-only or otherwise empty public projection returns None and still passes through the same source revision/supersession and retirement logic; no worker or publication/cache success is fabricated. Core immediately releases unreferenced no-output metadata while preserving the live inventory/monitor revision fences and old jobs awaiting retirement. CPU results are bound to an unforgeable local material-origin token, exact opaque zone authority, label, source, revision, job and original target. Sealed fields are read-only; safe callers cannot swap a different job's signed result into this job. The local token is process metadata, not a signature/proof/hash or remote receipt. Ciphertext is shared by Arc when the exact public/local products coincide. DHT accepts only `PublicPublication`; `LocalCache` has no conversion to it. `Sealed::local()` is None for PublicOnly, and the Core checks that output selection matches its configured cache mode. Empty/deletion updates supersede obsolete pending work and do not invent DHT erase.

`worker::Pool` owns finite threads and bounded input/result channels. Each original task derives its official storage query, durably reserves its expiration assignment, checks its unchanged cancellation/hard target, then seals. A late or canceled result cannot renew the target. Native owners stop before worker joins. No secret-bearing thread is detached. Kernel filesystem calls and cryptographic primitives cannot be forcibly interrupted by this owner; shutdown retains and joins their original ownership. Secrets/plaintext have zeroizing storage and redacted Debug output.

## Durable nonce configuration

`[zonemaster-rust] NONCE_DIRECTORY` selects an absolute ledger path whose parent
must already exist and be durable. The default ledger is
`${GNUNET_DATA_HOME}/gns-publication-rust-v1`. Its root is `GNUNET_HOME` if it
contains the data home, or the data home itself. The worker creates missing
directories and synchronizes their entries under the service identity. It can
also create the root if its parent is an existing namespace the service
controls; otherwise that root must already be provisioned and durable. On
Windows, the directory barriers require local NTFS and flush access.

The private `GnsPublication` snapshot stores only official storage queries and their expiration highwaters. `MAX_NONCE_KEYS` (default 65536) bounds the image before body allocation, and entries remain after label deletion. The host's `nonce::Config::new` and `nonce::Config::new_under` select the same direct and managed modes for embedding callers.

Every reservation opens the selected qualified snapshot under its exclusive writer lease, loads the current canonical image and commits the replacement through file synchronization, atomic publication, directory synchronization and readback. Same-process workers also serialize allocation without caching a body or unused counter ranges. Cooperating processes must select the same retained directory. Original writer-lock contention and the qualified backend's incomplete-initialization state retry within the same cancellation/hard bounds and retain their native cause. A fresh initializer holds its writer lease before atomically publishing the complete marker; another process cannot seize an empty canonical namespace from it. Missing history uses the record-derived minimum directly; an existing zero highwater still requires the next value. Identical complete serialized RDATA can share one common value meeting both minima; different public/local RDATA consumes the public value first and a strictly greater complete local value second. The local value also meets its own minimum. This ensures that NAMECACHE's greatest-expiration selection retains the paired full version rather than its public-only projection. A distinct pair whose public minimum is `u64::MAX` cannot allocate that later local value and returns Overflow before sealing. Equal RDATA can still share one value. PublicOnly reserves exactly one public value, including a final public `u64::MAX` when permitted by retained history; it has no unused local allocation. A previously consumed MAX still fails the next request. No record expiration is extended: authenticated record filtering still removes individually expired records. Exhausted `u64` space or history capacity refuses sealing.

The first reservation completes namespace initialization before any seal. Once
admitted, it completes the local write even if its caller cancels; late work
drops the assignment and does not seal. A live publisher binds subsequent
reservations to the original directory, marker and lock, and refuses an older
generation or a different image at the last verified generation. Later
verified generations from cooperating publishers advance this check even when
the current request is refused for capacity. A missing canonical image, bad
checksum, lost file identity, unavailable barrier or uncertain commit fences
further reservations. `Event::NonceReserved` and the terminal report expose
confirmed local transactions independently of ciphertext or remote publication.

Preserve the ledger with the zone authority and keep every cooperating
publisher on the same directory. A live publisher cannot prove the ancestry
of an unseen higher generation or detect a rollback that predates its start.
Copying an already used zone key to another host or unrelated ledger does not
recover prior history.

NAMECACHE receives the complete signed ciphertext. If the public DHT projection
omits live private records, a successful CACHE reply triggers a LOOKUP on the same
connection using the original job deadline. CACHE can return success while
retaining a different block with a later expiration. The public PUT therefore
waits until the authenticated LOOKUP returns exactly the ciphertext this job
sealed. A miss, mismatch, connection loss or timeout prevents that PUT.
Readback observes one cache at the time of the reply; it does not establish
durability or prevent later changes by another writer.

Sets without a separate private projection retain parallel lanes. A blocked DHT
producer does not stop the local cache write. Disabling NAMECACHE limits the job
to the public projection. Cancellation retains any partial frame until its suffix
drains or the original connection closes.

Every poll checks/registers all original native/child bounds before any enclosing canonical-clock wait, statistics admission or IO. Logical adjustment never remints absolute or native targets, revives retired state or renews an old lease. Real NAMESTORE/NAMECACHE `poll_native_guard` APIs settle original deadline/admission outcomes; guards are not assumed to return loss only. The cache first partial-input bound is independently retained and physically retires its MQ on expiry. Queue/capacity refusal uses registered finite backoff, not a busy loop.

## Foreground and native startup

`foreground::scheduled` retains PROGRAM scheduling on Unix and Windows. It
receives the selected Reporter, original activation and parent control, then
constructs one Resolver, listeners and worker owner. Bounded readiness observes
the same native stop source and logging failure latch; a failed or canceled
status cannot become a replacement READY. PROGRAM cancellation retains an actual
Resolver disconnect error independently of the task and scheduler result.

`service::Server` implements the official SERVICE with no domain IPC handlers: bounded sockets, normal canonical accept/ACL/Unix credentials, bounded native option diagnostics, EMFILE suspension, original first/partial/idle bounds and tolerant-unknown handling. Accept/credential/framing failures close only the original client. A connection grants no private-key or publishing authority. `foreground::scheduled` (feature `program`) composes PROGRAM/inherited descriptors, one shared Resolver and clock, stream/cache/DHT endpoints, worker lifecycle, signals and the existing STATISTICS handle. All 16 official nonpersistent statistics names are used. A statistics setter failure retires the original owner because it can follow admission; unknown deltas are not replayed. Final destroy/report is bounded independently and occurs before Resolver disconnect. The legacy statistic "Number of public records in DHT" describes completed local inventory sets, not a remote-storage proof.

`publish::DhtFactory` supplies the production default. It owns one caller
instance brand, borrowed by one real `gnunet-dht-client-host` for this entire run;
there is no self-reference, per-record connection, extra Resolver or hidden
scheduler. Public-only prepared bytes, original query and block expiration use
official PUT type11, replication5 and DEMULTIPLEX_EVERYWHERE1. Waiting
before DHT admission retains the same original job, canonical target and
native hard; an issued PUT never becomes a fresh operation after loss.

Flights plus retained terminal events share the configured parallel bound. Logical encoded source bytes are bounded by parallel times65535, while actual
native output/attempt capacity is one frame to avoid another full parallel set
of ciphertext copies. Caller-visible submission requires the original actual
whole local MQ write; it proves no remote storage or replication. Canceled whole
writes and original Lost notices retain their own typed facts. One shared error
cause is retained with Rc for affected jobs rather than duplicated payloads.

Native hard alarms and queued terminal notices are checked before canonical
clock polling. Expiry or cancellation physically retires the shared MQ or
pending native attempt; other issued operations keep their loss notices. Only not-yet-admitted values can continue to a first PUT within their unchanged
original bounds. Clock-free `retire_io` starts no replacement IO and a missing
epoch does not imply a missing native attempt. The whole publisher's explicit
`close` also retires an idle MQ before CPU workers join. Clock-free
`take_settled` transfers its already-owned terminal facts to a pre-reserved
`Owner::StopReport`; stopping never applies them as new business success. The
foreground returns its owned per-job `Report`, and `ShutdownFailure` preserves
that same report alongside original/independent errors, including later PROGRAM
cleanup failure. The standalone main prints one aggregate local-notice summary,
not one invented error per completed write. Private cache material has no
conversion into this public port.

The standard binary installs this factory and can construct the normal
foreground composition using its configured shared endpoints/clock. Explicit
embedding factories remain supported; None still refuses rather than providing
a fake sink. SDK features `zonemaster-alloc` and `official-zonemaster` retain the
existing pure/native boundaries.
