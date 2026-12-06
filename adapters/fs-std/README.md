# FS host

Native files, storage clients, task recovery and peer providers for the GNUnet FS
engine. Public contracts are documented in the [API reference](API.md).

| Area | Main interfaces |
| --- | --- |
| Local content | `Repository`, reusable `Buffers`, descriptor-anchored `OutputDir` |
| Service requests | `ipc::Client`, block lookup, LOC signing, indexing and unindexing |
| Transfers | Authenticated file/range/tree download and full/indexed publication |
| Search | Keyword/namespace sessions, probes and retained observations |
| Durable tasks | Download, publication, search, probe and unindex tasks; bounded catalog worker |
| Providers | DATASTORE, CADET, GAP/CORE and DHT serving/routing |
| Metadata | Shared extraction, keyword preparation and offline inspection |

| Host features | SDK features | Available operations |
| --- | --- | --- |
| None | `official-fs` | Local files, directory artifacts and repositories |
| `service` | `official-fs-client` | FS IPC, download, search and probes |
| `network` | `official-fs-network` | Full and indexed publication, caller-supplied metadata and namespace operations |
| `extraction` | `official-fs-extraction` | Offline metadata and keyword extraction |
| `network` + `extraction` | `official-fs-network` + `official-fs-extraction` | Automatic publication preparation, file-bound unindex and task catalog worker |
| `auto-share` | `official-fs-auto-share` | Directory sharing coordinator, including network and extraction |
| `server` | `official-fs-server` | FS daemon, index and peer providers |

The FS CLI enables publication and extraction.

## Native storage

`Repository`, input opening and buffered file/directory encoding and reading
share their content logic on Unix and Windows. `Buffers::new()` allocates no
storage. Local file operations reuse a block buffer (up to 32 KiB plus the
authentication tag). Network publication seals CHK blocks in the outgoing
DATASTORE frame. Indexed publication uses block scratch for source leaves and
sends their on-demand descriptors. Local and network directory readers share one
parser and grow reusable record and metadata scratch from actual input. The
repository separates
[shared admission](src/store/repository.rs) from [native operations](src/store/native.rs).
`Insert` distinguishes new and existing objects and carries `Retention`:
volatile backing or a synchronized file with a `DirectorySync` observation.
The [native directory barrier](../native-std/API.md#anchored-filesystem-operations)
reports the result separately from data-file synchronization. Cleanup errors
retain the completed retention separately.

Anchored plaintext output shares [path validation](src/output/path.rs),
[publication](src/output/observed.rs) and original directory owners on Unix and
Windows. `ReadFile::directory_sync` is present only after real file synchronization
and checked final naming; generic caller writers make no filesystem observation.
Windows output refuses device names, streams and spellings rewritten by Win32.

[Input roots](src/input_tree.rs) share original-handle child opening on Unix
and Windows. Bounded extraction snapshots live in
[input_tree/frame.rs](src/input_tree/frame.rs) and consume native enumeration,
full identities and change fences. Local names remain native; publication
metadata checks protocol encoding separately. Source fingerprints and automatic
sharing catalogs use tagged complete identities. Automatic sharing rechecks the
original catalog before acting on a scan or admitting a publication task.

The [extraction API](API.md#metadata-and-automatic-keywords) documents format
coverage, optional GNU libextractor and publication keyword selection.

The [task WAL](src/durable/store.rs) shares bounded framing, recovery and
unknown-write fencing. It uses native entropy, private directories, single-link
files and physical exclusive locks. `Store::directory_sync` reports the actual
root/parent naming barrier separately from synchronized WAL contents.

## Ownership and effects

File and directory operations keep the original descriptor and deadline.
Download windows share authenticated block storage across repeated leaves.
A [range request](API.md#downloads-and-ranges) verifies selected bytes only.
Output uses no-clobber commits below the original parent descriptor.

The [serving API](API.md#serving-and-routing) owns reply admission and its
index worker. The [task API](API.md#publication-tasks) covers partial output,
uncertain mutations and resumable plans.

See the [CLI guide](../../apps/gnunet-cli/README.md) and
[FS service configuration](../../apps/gnunet-service-fs/README.md).
