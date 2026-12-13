# CLI command reference

Choose a [command group](README.md#command-features) for build options and
companion binaries. See [output and completion](README.md#output-and-completion)
before processing streamed results.

## Statistics

`gnunet-statistics` uses the configured Unix or TCP service and prints text
rows. Use `-s` and `-n` to filter, `-w` to watch a selected statistic, `-q`
for values only, and `-S` to set the field separator. A positional value sets
the named statistic. Add `-p` to make the update persistent.

```sh
gnunet-statistics -s core -n peers -q
gnunet-statistics -s core -n peers -w
gnunet-statistics -s app -n counter -p 42
gnunet-statistics -r 127.0.0.1 -o 22224 -s core -n peers
```

When `-o` is omitted, `-r` uses `[statistics] PORT`. SET waits for service
processing confirmation and exits silently on success. GET streams rows and
requires the service END before successful exit.

`-t/--testbed DIRECTORY` selects numbered subdirectories and the first `config*`
file by name in each. GET groups by subsystem and statistic name. Columns follow
numeric node order and show zero for a statistic absent from a completed node.
SET applies the value to each node in order and stops on the first failure.
Earlier confirmed updates remain applied. Each node uses its own configured
endpoint. WATCH requires a single node.

TESTBED processes one node at a time with a 60-second operation deadline. The
limits are 256 nodes, 16,384 directory entries, 65,536 distinct statistics,
8 MiB of label bytes and 524,288 retained node values.

`gnunet-cli statistics` provides JSON output, explicit Unix sockets and
relative updates.

```sh
gnunet-cli --help
gnunet-cli --version
gnunet-cli statistics get /path/to/statistics.sock
gnunet-cli statistics get /path/to/statistics.sock core
gnunet-cli statistics get /path/to/statistics.sock core peers
gnunet-cli statistics set /path/to/statistics.sock app counter 42 --persistent
gnunet-cli statistics set /path/to/statistics.sock app counter -7 --relative --persistent
```

Use `-` to select the normal configured `[statistics]` Unix/TCP endpoint:

```sh
gnunet-cli statistics get -c /path/to/gnunet.conf - core peers
gnunet-cli statistics set -c /path/to/gnunet.conf - app counter -7 --relative --persistent
```

An explicit Unix socket disables TCP fallback. Put GET/SET options `-c`, `-L`
and `-l` before the endpoint; `--` ends option parsing. Explicit options override
`GNUNET_ARGS` defaults. An empty or omitted GET subsystem or name is a wildcard.
Trailing `--relative` selects a signed 64-bit SET value; absolute values are
unsigned 64-bit.

GET emits NDJSON rows with `uid`, `persistent`, `value`, `subsystem` and `name`
plus the exact `subsystem_bytes` and `name_bytes` arrays. Require exit zero and
`statistics_end` for a complete listing. SET reports `statistics_set_confirmed`
after the service processes the update, or `statistics_set_noop` for relative
zero (which opens no connection). An unconfirmed update is never replayed.
GET and SET use a ten-second operation deadline and a separate cleanup bound.
A stopped or failed command may already have emitted rows.

## CADET inspection

Use an explicit CADET Unix socket to list peers, tunnels or paths to a peer:

```sh
gnunet-cli cadet peers /path/to/cadet.sock
gnunet-cli cadet tunnels /path/to/cadet.sock
gnunet-cli cadet paths /path/to/cadet.sock PEER 5000
```

`PEER` accepts a GNUnet identity or hexadecimal bytes. Each query accepts a
final nonzero timeout in milliseconds (default 10000). The last example allows
five seconds. The command streams `cadet_peer`, `cadet_tunnel` or `cadet_path`
JSON rows. Only `cadet_end` with exit zero completes the listing. A timeout
before END or a `cadet_interrupted` event leaves the listing incomplete.

## PEERSTORE input

`gnunet-cli peerstore store UNIXPATH SUBSYSTEM PEER KEY VALUE_FILE` reads
up to 65,535 bytes from a regular file before starting the IPC timeout.
Larger inputs fail. On Unix a named pipe is rejected without waiting for
a writer. Ordinary filesystem operations can still block.

## Installed file-sharing commands

```sh
gnunet-fs -c gnunet.conf --list-indexed
gnunet-publish -c gnunet.conf -n input-file
gnunet-publish -c gnunet.conf -k '+guide' -u 'gnunet://fs/chk/…'
gnunet-search -c gnunet.conf -N 5 -t '30 s' one two
gnunet-unindex -c gnunet.conf -V published.txt
gnunet-download -c gnunet.conf -n -o download.bin 'gnunet://fs/chk/…'
```

The installed commands discover FS and DATASTORE from GNUnet configuration.
`gnunet-fs -i` prints the original filename bytes and adds the eight-character
hash prefix with `-V`. `gnunet-unindex` uses the configured FS extraction
settings and reports completion after the matching FS acknowledgement.

`gnunet-publish` publishes a regular file or directory through the configured
services. Files are indexed by default. `-n` fully inserts encrypted content.
Directory entries carry verified inline data for small files and subdirectories
when it fits within the entry's existing block count.
The command accepts anonymity, priority and replication levels, repeated
top-level metadata (`-m TYPE:VALUE`) and an optional publication date (`-E`).
Repeated `-k TERM` adds literal keywords to the root object, and a leading `+`
marks a mandatory term. The command prints the URI after publication confirms
it. If extraction and `-k` provide no keywords, the content is still published
and accessible by URI. `-u URI` with `-k` publishes keywords for the supplied URI
without inserting its content and completes silently after DATASTORE
acknowledges the records.
With `-a 0`, the configured FS service signs the file and directory locations.
The command uses those signed LOCs in directory entries, keyword and namespace
records, and the final report. If the signer is unavailable, remaining objects
use their CHKs.
`-e` previews metadata and keywords without opening the publication services.
Its headings use the GNUnet message catalog; field names use the canonical
libextractor names.
Preview, simulation and publication apply the same directory rule: keywords
shared by a strict majority of direct children move to the parent, and shared
metadata is copied there. Root annotations and the local publication date are
applied afterward and do not create keywords.
`-s` computes file and directory CHKs without storing blocks or creating a
publication task. `-V` reports plaintext encoding progress and directory
totals. Repeated `-V` also reports scanning and metadata extraction.

`-P EGO -t LABEL` publishes the root in the selected EdDSA IDENTITY namespace.
`-N LABEL` signs a continuation and records the acknowledged update under
`[fs] UPDATE_DIR/rust`. `-P` can be combined with `-u`, `-e` or `-s`.

`gnunet-search` accepts keyword operands or a KSK or SKS URI. `-b` prints the
search URI without connecting to FS. `-N` stops after the selected number of
distinct results. `-o FILE` writes a GNUnet directory and permits `-s` to
suppress result text. Omit `-t` or select zero to wait for a stop signal or
result limit. `-f`, `-F` and `-i` select result, directory and metadata formats.

`gnunet-download` accepts a CHK or signed LOC URI with `-o/--output`, anonymity
with `-a` and local-only retrieval with `-n`. With `-R -o album.gnd`, it
keeps the authenticated directory index at `album.gnd` and extracts entries
under `album/`. Use `-R -o album/.gnd` to put the index inside that directory.
Entries without an original name use the reference metadata and MIME rules,
then the canonical URI when needed. Each resulting name must fit in a single
native path component. Without the `.gnd` suffix, `-R` still downloads a single
file. The command creates missing parents of the user-selected output path.
Transfers have no overall timeout and can be interrupted by a stop signal.
Incomplete files stay at their selected names by default.
Run the same command to authenticate and reuse retained data and index blocks.
`-D` removes incomplete outputs when the transfer stops. Completed siblings
remain available. A nonempty existing file needs matching authenticated data
before it is updated. On success, the file contains exactly the verified
plaintext.

`-r` bounds outstanding block requests. For recursive extraction, `-p` bounds
simultaneous files. Directory indices are authenticated before their entries
are used.
`gnunet-cli fs --help` lists the grouped commands for separately managed
download state.

## FS local repository

Local FS commands use official content blocks and CHK/LOC URIs:

```sh
gnunet-cli fs import /existing-parent/repository input-file
gnunet-cli fs pack /existing-parent/repository first-file second-file
gnunet-cli fs cat /existing-parent/repository gnunet://fs/chk/...
gnunet-cli fs export /existing-parent/repository gnunet://fs/chk/... new-output-file
gnunet-cli fs ls /existing-parent/repository gnunet://fs/chk/...
```

Import prints its CHK URI; pack imports an explicit file list and streams
an official directory of the resulting CHKs. Cat streams authenticated plaintext; export
publishes a fully authenticated new file without replacing an existing target. Directory listing emits JSON entries with raw URI/filename bytes and parent
coordinates. FS filesystem arguments retain native Unix bytes. These commands
use the selected local repository.

## FS metadata inspection

Offline metadata and keyword preview uses the same extraction policy as publication:

```sh
gnunet-cli fs extract input-file-or-directory --timeout 30
gnunet-cli fs extract input-file -D -m '4:Selected title'
```

Each NDJSON object carries its root-relative path, metadata and automatic
terms. Require exit zero and `fs_extract_complete` for a complete walk.
`-c`, `--extractors` and `--extractor-library` select providers as for
publication; manual metadata applies only to the root.

## FS publication and download

Service-backed publication and download use explicit official service sockets:

```sh
gnunet-cli fs publish /path/to/datastore.sock input-file
gnunet-cli fs publish-indexed /path/to/fs.sock /path/to/datastore.sock input-file
gnunet-cli fs publish-keywords /path/to/datastore.sock 'gnunet://fs/ksk/alpha+alpha+beta' 'gnunet://fs/chk/...'
gnunet-cli fs publish-namespace /path/to/datastore.sock namespace.seed label '' 'gnunet://fs/chk/...'
gnunet-cli fs fetch /path/to/fs.sock 'gnunet://fs/chk/...' new-output-file
gnunet-cli fs publish-tree /path/to/datastore.sock source-directory
gnunet-cli fs publish-tree-indexed /path/to/fs.sock /path/to/datastore.sock source-directory
gnunet-cli fs fetch-tree /path/to/fs.sock 'gnunet://fs/chk/...' new-output-directory
```

These commands accept an optional positive timeout in seconds (default 300).
Publication uses anonymity 1, priority 365, replication 1 and a two-year TTL.
Keep indexed source files available to the FS service. Repeated keywords each
contribute weight. Namespace publication takes a raw 32-byte seed and signs one
label with an optional next label (empty in the example). See the
[FS task API](../../adapters/fs-std/API.md#publication-tasks) for persistent jobs.

Publication JSON reports acknowledged local writes and partial failures; require
exit zero and a completion event. The URI appears in `target_uri` when UTF-8, or
`target_uri_bytes` otherwise. Unknown weighted writes are never replayed.

Tree publication refuses symlinks and special files. Tree extraction requires a
new destination, authenticates parents before using their entries, and refuses
unsafe or conflicting names. It retains completed output on failure and reports
the failed path. Both commands use one deadline for the entire tree.
`publish-tree-indexed` inserts directories in full and registers files as
on-demand leaves. `indexed_files` counts acknowledged source paths,
`stored_bytes` counts accepted payload bytes, and `encoded_bytes` counts bytes
computed during encoding. Partial failures report a file ID and registration
certainty when available.

## FS search export

FS search can save the result references as a standard GNUnet directory:

```sh
gnunet-cli fs search /path/to/fs.sock 'gnunet://fs/ksk/alpha' 30 100 --output new-results.gnd
gnunet-cli fs search /path/to/fs.sock +alpha 'two words' --timeout 30
gnunet-cli fs search /path/to/fs.sock --keywords '+alpha "two words"' --timeout 30
```

`-n` or `--no-network` restricts both initial and namespace update queries to
local FS. Use `--` to search for the literal flag text.

`-o` is the short form of `--output`. After the original search is canceled, the
export uses its final visible URIs and merged metadata without downloading the
referenced content. The timeout, result limit, SIGINT or SIGTERM ends this finite
observation; `partial_search` remains true. Empty observations produce a valid
empty directory. A search or JSON-output failure still attempts to save results
already retained, and search, export and cleanup failures remain independent.

Missing output parents are created relative to the nearest existing directory.
The writer synchronizes the new artifact before publishing it or atomically
replacing the original single-link regular file in a trusted directory.
Directories, symlinks and hard links are refused. Reports distinguish written
bytes and final-name and synchronization outcomes. Export is a separate bounded
phase after search; it accepts up to 1024 entries, 2 MiB per metadata encoding,
32 MiB of retained entry artifacts and a 64 MiB directory.

## FS unindex tasks

Persisted unindex uses the same native workflow with a separate locked task:

```text
gnunet-cli fs unindex-task-create new-task indexed-file
gnunet-cli fs unindex-task-run /path/to/fs.sock /path/to/datastore.sock new-task 300
gnunet-cli fs unindex-task-status new-task
gnunet-cli fs jobs-add catalog unindex new-task --slice 300 --quota 32 --repeat 1
```

For a task that still needs native extraction, pass its original native-library
and plugin selection again through `-c`, `--extractor-library` and `--extractors`.
The current explicit CLI/config-file selection grants execution authority;
stored task settings grant none. Native selection must match the task exactly.
Status, cancellation and already retained keyword selection require no library
load. Resume accepts these metadata options after the optional timeout; `--`
preserves literal positional names. Unindex tasks reject manual `-m` annotations.

Resume rehashes the original file and distinguishes old accepted receipts from
current responses. The quota counts only this run's REMOVE STATUS replies;
a zero status still carries the service's absence/backend-error ambiguity. An
unfinished mutation blocks automatic resume. `fs unindex-task-restart <task>`
explicitly leaves that request Unknown and permits a fresh attempt; it sends
nothing and gives no old request a successful outcome. `fs unindex-task-cancel`
permanently stops future work. SIGINT/SIGTERM during a run pauses and drains the
same native owner before returning. Task access uses an exclusive physical lock;
this is not a new multi-process live-control protocol.

## FS unindex

File-level unindex uses the original FS and DATASTORE services:

```sh
gnunet-cli fs unindex /path/to/fs.sock /path/to/datastore.sock indexed-file 300
gnunet-cli fs unindex /path/to/fs.sock /path/to/datastore.sock indexed-file 300 --keywords 'gnunet://fs/ksk/known+labels'
```

The current regular file must be available and stable. The operation hashes and
re-encodes the same open descriptor, removes exact local on-demand leaf records
and index ciphertext, then cleans matching keyword records before requesting the
original FS index removal. Returned keyword rows are authenticated and matched
against this file's CHK before their original bytes are selected for removal. Default keywords use the bounded current-file extractor; repeatable `--keywords`
adds known custom KSK terms. This cannot reconstruct every historical label or
revoke remote copies. A changed or missing file cannot establish that an older
version's index was removed.

`fs_unindex_complete` requires the FS acknowledgement and no zero REMOVE
statuses. `fs_unindex_partial` retains zero statuses, which can mean absence or a
backend failure; its zero exit means the index acknowledgement was received,
with that ambiguity explicitly reported. Positive REMOVE statuses are local
service replies, not counts of deleted rows or independent durability receipts. `fs_unindex_failed` retains partial work and the original failure, with a
nonzero exit. Cleanup, signal and diagnostic-output failures remain independent;
an output failure can occur after index removal. Unknown mutations are never
automatically replayed.

The default 300-second deadline covers both file passes and every service phase. SIGINT/SIGTERM cancels the same operation through its settlement and physical
connection close. Regular-file and metadata calls are synchronous OS boundaries;
they cannot be interrupted while an individual call is blocked. The tree streams
through reusable block buffers. Defaults bound files to 256 GiB, the combined
keyword set to 256, returned rows to 4096 per keyword and 16384 overall, and
metadata probing to 64 KiB. Exact local value removal can also affect identical
shared content under the official DATASTORE contract.

## FS index listing

List the indexed files observed through one original FS service query:

```sh
gnunet-cli fs list-indexed /path/to/fs.sock
gnunet-cli fs list-indexed /path/to/fs.sock 30 100000
```

The optional arguments are timeout seconds (default 300) and maximum records
(default 65536, range 0..1000000). Each `fs_indexed_file` row streams the actual
64-byte `file_id_bytes` and original `filename_bytes`. `filename` contains the
UTF-8 name when valid, otherwise null. No whole-list collection or filename
opening is performed. These are service observations, not authority to open
those paths or an atomic filesystem snapshot.

The final `fs_index_list_stopped` row marks `complete` only after an actual
IndexEnd. Exactly N entries still permit IndexEnd at a bound of N; entry N+1
ends the query as partial, counting that extra observation without emitting it. A zero limit can complete an empty list. Timeout, SIGINT/SIGTERM, EOF, service
loss and capacity failure retain partial facts and return nonzero. Rows from a
replacement connection are never appended to the original list.

`observed_records` counts received entries; `emitted_records` advances only
after a complete row and flush. Output failure can leave a partial JSON line. Require exit zero, `complete: true` and `output_rows_complete: true` before
treating output as a complete list response. The original native deadline never
renews between rows, and shutdown retains operation, physical close, signal,
row-output and terminal-output errors separately. Individual synchronous output
calls cannot be preempted by the deadline.

## FS metadata options

Use `-m 'title:My public title' -m 'description:Public annotation'` to annotate
the root file or directory. `gnunet-publish` accepts canonical English type names
and names from the installed `libextractor` message catalog for the selected
locale. If several types match, the highest type number wins. An unrecognized
name produces a notice on stdout and stores the entire argument as type 45
(`unknown`). An explicit `unknown:VALUE` stores only `VALUE`.

The `fs publish-keywords` and `fs publish-task-keywords` subcommands accept
the same option with canonical English names. Values are NUL-terminated UTF-8
with plugin `<gnunet>` and MIME `text/plain`. Filename fields normalize path
separators. Empty values are preserved. The default manual limits are 32
arguments and 32,768 bytes of retained or serialized metadata; the per-object
limits also apply. Invalid and over-limit arguments fail.

Manual annotations apply only to the root. They leave file CHKs unchanged,
can change a directory CHK, and do not generate automatic keywords. They also
work with `-D`, which disables automatic keyword selection.

Direct keyword and namespace commands accept `--metadata-compression
never|adaptive|always` (default `never`). `adaptive` uses zlib when smaller;
`always` requires compression. With no `-m`, metadata is absent. The namespace
commands accepting `-m` are `publish-namespace`, `namespace-publish`,
`publish-task-namespace` and `publish-task-managed-namespace`. The installed
`gnunet-publish -u URI` uses adaptive compression; see the
[provider contract](../../adapters/fs-std/API.md#standard-metadata-provider)
for the KSK/SKS ordering difference.

Use `--` before literal arguments that begin with a dash. Values for `--update`
and `--timeout` are consumed by those options even when they resemble a flag.

## NAMESTORE administration

```sh
gnunet-namestore -c gnunet.conf -z local-zone -a -n host -t A -V 192.0.2.10 -e 1d -p
gnunet-namestore -c gnunet.conf -z local-zone -D -n host
gnunet-namestore -c gnunet.conf -z local-zone -D -r
gnunet-namestore -c gnunet.conf -z local-zone -m
```

`-a` adds a record and `-d` deletes matching records. `-i` sets the zone
nickname, and `-Z KEY` looks up a
delegation by its public key. `-D` displays records, `-r` selects record-line
output, and `-m` follows changes. `-S` imports
record-line groups from standard input. The command resolves local zone names
through IDENTITY and applies updates through NAMESTORE.
`-B COUNT` sets the maximum label groups per atomic STORE during import. Group
count, zone changes and frame size can all end a batch. The default target is
1000 with up to 256 groups in a single request.

Record edits, URI import, nickname changes, display and reverse lookup may be
combined with monitoring. Mutations settle against the service before output
queries run. `-m` begins with the resulting state and then follows changes.
All-zone monitoring also follows IDENTITY name changes. Native maintenance
lookup includes the apex nickname when its visibility filters allow it.

`-O` lists records without a current IDENTITY owner and prints their recovery
keys. `-P` purges orphaned labels across all zones. `-X -z EGO` purges records
in the selected zone.

## NAMESTORE delegation import

`gnunet-namestore` imports public delegations through configured NAMESTORE and
IDENTITY Unix or TCP endpoints. Select the local ego with `-z/--zone`.

```text
gnunet-namestore -z local-zone -e 1a -u 'gnunet://gns/<58-character-typed-public-key>/<label>'
```

The default URI handler passes `-e 1a -u URI`. Set the local ego for this
invocation in the handler's normal configuration.

```ini
[namestore]
URI_IMPORT_EGO = local-zone

[uri]
gns = gnunet-namestore -e 1a -u
```

The standalone command supports URI import, `-s/--shadow`,
`-M/--maintenance` and common PROGRAM options such as `-c`. It accepts
GNUnet time text such as `1a` and `never`. See `gnunet-cli namestore --help`
for the grouped commands. The grouped URI import uses explicit sockets.

```text
gnunet-cli namestore import-uri /path/to/namestore.sock 'gnunet://gns/<58-character-typed-public-key>/<label>' --identity-socket /path/to/identity.sock --ego local-zone --expiration-us 31536000000000 --relative 1
```

This replaces the complete label set with one PKEY or EDKEY record, after real
IDENTITY lookup. It accepts the existing GNUnet typed public-key text, preserves
case/Unicode in the label for service NFC, and refuses empty labels, additional
path components, queries, fragments and whitespace. Percent sequences are literal
label bytes; no URL decoding or URI-provided private key is used. Expiration is
absolute microseconds unless `--relative 1`; `--shadow 0|1` and
`--maintenance 0|1` set the standard record flags, defaulting to zero.

The record contains the 32-byte public key, with its type in the record header.
See the [upstream importer limit](../../IMPLEMENTATION_STATUS.md#namestore-and-gns)
for the C representation difference. Success requires the NAMESTORE result;
requests of unknown outcome are reported and never replayed.

## NAMESTORE zone files

`gnunet-namestore-zonefile` reads a public zonefile from stdin and uses the
configured NAMESTORE and IDENTITY endpoints. Use `-z/--zone` to start in an
existing ego. A missing initial ego exits with status 2. The command prints a
summary of confirmed record sets and records after a successful import.

```sh
gnunet-namestore-zonefile -c gnunet.conf -z example < public-zone.txt
```

The same importer is available with explicit sockets, input files and resource
options through the grouped CLI.

```text
gnunet-cli namestore import-zonefile /path/to/namestore.sock --identity-socket /path/to/identity.sock --input public-zone.txt --timeout-ms 60000
```

Input defaults to stdin. A synchronous bounded read finishes before any ego,
entropy or STORE operation; a blocked OS read is not advertised as cancelable by
an asynchronous timeout. The subsequent single deadline covers parsing and all
protocol operations, without being renewed for each origin or record set. Defaults are16MiB complete UTF-8 input,65536 records and128 retained origins;
`--max-input-bytes`, `--max-records` and `--max-zones` can select bounded limits. Physical lines are limited to4096 bytes, logical records to65535 bytes and each
adjacent name group to50 records fitting one standard STORE frame.

`$ORIGIN` selects the literal ego name without its final dot. Only an actual
IDENTITY lookup result `IDENTITY_NOT_FOUND` permits creating that origin as an
EdDSA ego. Other errors, unavailable sources and unknown CREATE results stop the
import. An optional `--zone EGO` supplies an initial literal existing ego;
it never creates a missing initial ego. `$TTL` takes decimal seconds and starts
at zero; each record keeps the TTL current when it was parsed, with the standard
relative-expiration flag. `$TTL` does not flush or rewrite older records.

Relative owners, FQDN owners under the current origin, the origin apex `@`, and
owner inheritance on `IN` lines are accepted. Quoted values and parenthesized
physical continuations retain their quotes, parentheses and backslashes for the
existing record text codec. RDATA domain names are not expanded by `$ORIGIN`. Unsupported directives/classes/types and incomplete final quotes/parentheses
are explicit errors. Owner Punycode conversion uses the existing IDNA utility;
`--record-profile native|little|big` selects existing packed Messenger record
layout where relevant and defaults to native.

The importer replaces a complete adjacent origin/owner group on the same actual
NAMESTORE MQ, and flushes the final group at legal EOF. It does not append, merge
nonadjacent repetitions, or promise a whole-file transaction. Each successful
original STORE result advances the stored set/record counts before output is
attempted. A late syntax, conversion or service failure preserves these known
results and reports the staged or unknown remainder, including a converted record
that was not yet inserted into a group. `converted_records` counts completed text
conversions; `converted_unstaged_record` exposes that separate pending record. CREATE/STORE outcomes with
possible exposure are never replayed. Shutdown physically closes the original
MQs and retains business, entropy and independent diagnostic/flush failures;
local admission or whole socket writes are not successful service results.

## NAMESTORE record lines

NAMESTORE reads and writes the standard record-line format through the same
original native clients:

```text
gnunet-cli namestore export-recordline /path/to/namestore.sock --identity-socket /path/to/identity.sock --ego alice > records.txt
gnunet-cli namestore import-recordline /path/to/namestore.sock --identity-socket /path/to/identity.sock --input records.txt
```

A group begins with `<label>.<owner>:`; the first dot separates its literal label
from an existing ego name or a standard typed public key. The record lines are
`  TYPE EXPIRATION [pSrsC] VALUE`. Expiration is raw unsigned microseconds: `r`
means a relative duration, otherwise an absolute expiry. `p` means public;
without it a record is private. `S` means supplemental, `s` shadow and `C`
critical. Values use the existing active GNS record text codecs and the selected
`--record-profile native|little|big` (default native). No ego or key is created or
imported. Public owner headers are matched against a ended IDENTITY
inventory; malformed typed-public-key text falls back to an ego lookup. An ego name that itself names another valid public key is exported using its
public-key spelling, so reimport selects the intended authority.

Each explicit header ends the previous group, including repeated identical
headers. Each nonempty group replaces the complete label set with one original
atomic STORE; later repeated groups replace earlier ones. Blank lines and
header-only groups have no write effect. The final nonempty group is submitted
only after a legal EOF. This is a sequence of label replacements, with no
whole-file transaction or append/merge promise. Every STORE result keeps
the original group's line range and raw service/local outcome. Only code zero
increments stored counts. Local unsent, rejected and exposed unknown writes are
distinguished; shutdown drains the original completion after physically closing
its source and retains its original loss cause. No uncertain mutation is
replayed. A late syntax, conversion, IO or service error preserves known earlier
results and the staged or unknown remainder.

Import uses stdin by default (`--input -`) and a zeroizing 8KiB read buffer plus
one bounded line/current record group. It does not retain the whole file. Export converts a complete returned group before writing that group and counts
successful partial OS writes separately from complete groups. Its text goes to
stdout; its terminal JSON diagnostic goes to stderr. Import emits JSON receipts
and a terminal diagnostic on stdout. A complete result requires exit zero and
`complete: true`; export additionally requires the original iterator END,
not a local limit, STOP write or elapsed observation window. Service-side
iteration filters and concurrent changes retain the standard service semantics. Export `--filter U16` defaults to the public CLI's ordinary filter0; maintenance1
and omit-private2 bits can be selected explicitly, including their combination. Other bits are passed to the service. A complete export means END for
this selected view, not an atomic raw database image or a promise to include
filtered maintenance/private records or expired records.

The same original `--timeout-ms` budget (default30000, maximum86400000) covers
input opening/reading, conversion, owner resolution and all protocol work;
it is never renewed per group or ego. Synchronous OS input/output, including
flush, cannot be interrupted by the asynchronous deadline; an expired budget
is observed on return and prevents further protocol work or successful exit. `--max-bytes` bounds complete input on import or output on export (default16MiB,
maximum64MiB). `--max-records` and `--max-sets` default65536, maximum1000000;
`--max-egos` defaults128, maximum4096. `--max-records-per-set` defaults4095, the
16-bit frame/header bound, and can be reduced explicitly. Actual serialized
padding and NAMESTORE prefixes impose the exact smaller per-frame limit; the
service's configured record limits still apply. Physical input lines are bounded
to262652 bytes. Reaching a bound is an error, never a fabricated EOF or END.

The pinned C importer recognizes lowercase `s` for SHADOW, while its exporter
incorrectly emits a second uppercase `S`; this exporter uses the readable
lowercase spelling. The public line format has no maintenance/unknown flag
spelling, no escaped header labels and no multiline value representation. If the selected view returns maintenance records, their unsupported flags are
refused explicitly. Unknown/inactive types, unsupported flags, labels with a dot or
leading whitespace, embedded line terminators and values whose normal text codec
cannot reproduce their binary bytes fail instead of silently changing data. Synthetic NICK records attached to non-apex iterator rows are excluded like the
public exporter. The existing numeric JSON interface remains available when a
record cannot be represented in this public text grammar.

## VPN

`gnunet-vpn -c gnunet.conf -4 -i 192.0.2.1` prints the matching allocated
address from the configured VPN service. Use `-p PEER -s SERVICE` with `-t`
for TCP or `-u` for UDP. `-d` sets the lease duration. The installed command
uses the official 300 ms default lease and retains the independent ten-second
response bound.

VPN allocation uses one explicit official VPN service socket:

```sh
gnunet-cli vpn internet /path/to/vpn.sock 192.0.2.1 --family 4
gnunet-cli vpn internet /path/to/vpn.sock 2001:db8::1 --family 6 --lease-ms 60000
gnunet-cli vpn service /path/to/vpn.sock PEER service-name tcp --lease-ms forever
```

`service` accepts `tcp` or `udp`; the descriptor hashes the exact UTF-8 name
bytes using the official service-name algorithm. Default lease duration is five
minutes and the independent response timeout is ten seconds. `--family any`
sends AF_UNSPEC. `--af-profile native|linux|darwin|freebsd|windows` explicitly selects the service
endpoint's C family constants, with native as default. No DNS name resolution is
performed for a numeric Internet target.

Only a matching USE_IP result produces `vpn_allocation`; `allocated:true`
and exit zero indicate address allocation, without asserting a connected exit,
packet forwarding or host route installation. A service allocation failure has
`allocated:false` and a nonzero exit. A local deadline/cancellation/loss emits
`vpn_local_end` with `unsent` or `unknown`; unknown means a lease may exist. No
request is replayed after loss. Ctrl-C suppresses the callback, drains only an
original partial IPC frame under a finite bound and closes the original MQ. The command creates no TUN device and does not change addresses or routes.

## REGEX

`gnunet-regex EXPRESSION` emits canonical peer identities and GET and PUT
paths until stopped. `-a` announces a regex, `-r` sets its refresh interval,
and `-c` sets compression. Zero refresh sends once. The installed command
uses normal GNUnet default configuration. The official `-c` compression
option takes the place of PROGRAM's short configuration option.

REGEX uses an official service socket and one retained registration per command:
The official byte grammar uses grouping, alternation and postfix `*`, `+`, `?`;
`.` and brackets are literal bytes.

```sh
gnunet-cli regex search /path/to/regex.sock 'literal string'
gnunet-cli regex search /path/to/regex.sock 'literal string' --max-results 0 --timeout-ms 30000
gnunet-cli regex announce /path/to/regex.sock 'prefix(a|b)+' --compression 4 --refresh-ms 1000 --hold-ms 5000
```

Search prints NDJSON peer and GET/PUT path observations, including repeated
results. It stops after one result by default. `--max-results 0` waits under the
configured deadline. REGEX has no wire END, so hitting the deadline exits
nonzero even if observations were printed. Results identify candidates, not
authenticated connections.

Announce accepts 16-bit `--compression`/`-c` (default 0) and
`--refresh-ms`/`-r` (default 300000; accepts `0` and `forever`).
`--hold-ms` defaults to 300000 and is measured after the first whole local
write; use zero to finish at that write. `regex_queued` and `regex_written`
report local progress. There is no service ACK; exit zero means the selected
write and hold completed.

Both commands accept `--timeout-ms` (default 30000 for search, 315000 for
announce), `--send-timeout-ms`, `--io-slice-bytes` and `--path-entries`. Search
also accepts `--first-result-ms`. Quote the expression or string as one
argument. A source loss emits `regex_source_lost` and any re-registration keeps
the original deadlines. `regex_local_end` reports the local stop and write
exposure. Ctrl-C or timeout closes the connection.

## Revocation

```sh
gnunet-revocation -c gnunet.conf -t PUBLIC_KEY
gnunet-revocation -c gnunet.conf -R local-ego -e 1 -f ./local-ego.proof
gnunet-revocation -c gnunet.conf -p -f ./local-ego.proof
```

`-t` queries the configured REVOCATION service. `-R` resolves the named local
IDENTITY ego and prepares a signed public revocation certificate. `-f` saves
or resumes proof work, and `-p` submits a verified certificate. `-e` selects the
requested epoch count. Checkpoint updates require a private single-link proof
file in a directory owned by the caller and protected against foreign writes.
The proof file contains the official public certificate. Private key bytes
remain in the original process during signing.

## RECLAIM

```sh
gnunet-reclaim -c gnunet.conf -e example -D
gnunet-reclaim -c gnunet.conf -e example -i name,email -U https://rp.example/ -T
```

The installed command uses configured RECLAIM and IDENTITY endpoints.
It handles attribute changes and listings, credential storage and listings,
and ticket issue, listing, consumption and revocation. Ticket issue selects
the relying party URI with `--rpuri`. Revocation accepts the issued GNS ticket
name or the fixed binary ticket in GNUnet Base32. A combined invocation resolves
the ego once, applies stores, deletion and revocation, then issues or consumes
tickets before listing. Each action waits for its original service reply or
END. A failed action stops the sequence.

## Process watchdog

`gnunet-timeout SECONDS EXECUTABLE [ARG ...]` runs a command under an isolated
Unix process group or Windows job. A zero timeout selects 600 seconds. The
watchdog returns the child's original exit status when it finishes in time.
On timeout it terminates the owned processes, prints the timeout diagnostic
and exits with status 3. On Unix, a shell-managed terminal stop suspends the
owned command group with the watchdog. Resume uses the original deadline.
With piped streams, the shell pipeline keeps the foreground until the owned
command needs terminal access. After a private foreground handoff, an observed
job-control suspend restores the terminal and propagates the stop to the
watchdog's original shell job when its parent, process group and terminal
session still match. Background terminal read and write stops use the same
shell job. An explicit `/dev/tty` read can request the handoff with all standard
streams redirected when the controlling terminal can be verified. A directly
targeted `SIGSTOP` on the wrapped command suspends the watchdog and its isolated
command group.

## DID

`gnunet-did -c gnunet.conf -C -e example` creates a document for the named
local identity. Use `-g -d DID` to resolve it or `-A` to list identities.
`-R -e EGO -D JSON` validates and replaces the DID document for the selected
identity. `-r -e EGO` removes the corresponding DID record while preserving
the zone's other records.

## IDENTITY keys

`gnunet-identity` uses the configured Unix or TCP service. It accepts common
PROGRAM options such as `-c` and prints GNUnet text key output.

```sh
gnunet-identity -C example
gnunet-identity -d -e example -q
gnunet-identity -m -e example
gnunet-identity -D example
```

Use `-Y` to generate ECDSA or `-P PRIVATE_KEY` to import a typed key. CREATE
and DELETE are silent on success. With `-V`, CREATE prints the new public key.
`-p` includes the private key in display output or verbose CREATE output.
An invocation can combine both mutations, listing, monitoring and message
operations. DELETE enters the original service queue before CREATE. A listing
ends at the initial inventory boundary. A monitor continues until interrupted
or a terminal failure occurs. After a transient source loss, it opens a new
connection and prints its fresh inventory within one 30-second recovery bound.
Original mutation requests retire with their observed outcomes before the next
connection is admitted.

Explicit IDENTITY private-key backup and restore use the existing official key
format, not a repository/export envelope:

```text
gnunet-cli identity export /path/to/identity.sock EGO
gnunet-cli identity create /path/to/identity.sock RESTORED_EGO --private-key PRIVATE_KEY
gnunet-cli identity lookup /path/to/identity.sock EGO --private-keys
gnunet-cli identity list /path/to/identity.sock -p
```

`export` writes exactly one 58-character Base32GNS private key and newline.
Ordinary JSON includes only public keys. Explicit `--private-keys`/`-p` adds
`private_key` to list, monitor, lookup and successful-create output.

CREATE accepts `--private-key`, `--privkey` or `-P`, and refuses combining an
import with `--type`. It accepts the complete typed ECDSA/PKEY or EdDSA/EDKEY
value, including the key type prefix; it refuses malformed keys before sending
CREATE. Require the service result for success. An unconfirmed CREATE is never
replayed. The destination of exported data is caller-owned. Key material passed
on the command line can be visible to OS process inspection.

## IDENTITY message envelopes

The standalone command accepts the official message options.

```sh
gnunet-identity -W 'message' -k RECIPIENT_PUBLIC_KEY
gnunet-identity -R BASE32_ENVELOPE -e example
```

IDENTITY also exposes the official one-shot message envelope through actual
normal commands:

```text
gnunet-cli identity encrypt TYPED_PUBLIC_KEY MESSAGE [--timeout-ms 30000]
gnunet-cli identity decrypt /path/to/identity.sock EGO BASE32_ENVELOPE [--timeout-ms 30000]
```

Encryption runs locally. Decryption looks up the exact ego without creating or
changing it. The command accepts both typed IDENTITY key families and up to 1 MiB
of message bytes. Success writes one Base32GNS ciphertext line or the original
authenticated plaintext plus a newline. The envelope uses official HPKE with a
terminal NUL; decryption refuses missing or interior NUL bytes. Command-line
message arguments can be visible to OS process inspection.

## TRANSPORT monitoring

`gnunet-transport -c gnunet.conf -a -V` prints the configured service's
virtual-link snapshot. `-a` includes unconfirmed links and `-p PEER` filters
for one exact peer. The snapshot terminates on the actual service END.

TRANSPORT queue monitoring and virtual-link enumeration use the native
CLIENT owner and standard PROGRAM/configuration/Resolver/clock path:

```sh
gnunet-cli transport links - -c /path/to/gnunet.conf --include-unconfirmed
gnunet-cli transport links /path/to/transport.sock --peer PEER
gnunet-cli transport monitor - --one-shot --timeout-ms 30000
gnunet-cli transport monitor - --continuous --duration-ms 300000
```

`-` selects the configured `[transport]` Unix/TCP endpoint. An explicit socket
path disables TCP fallback. `--peer` accepts the existing GNUnet peer spelling or
hex form. Records are bounded NDJSON with physical source epochs, all
public numeric fields and exact address/communicator bytes as hexadecimal. No
aggregate row count limit narrows an otherwise valid server listing.

A one-shot succeeds only after the expected MONITOR_END/LINK_LIST_END,
the complete terminal output line and stdout flush. EOF, timeout and cancellation
never stand in for END. Continuous mode emits source boundaries, explicitly
restarts retired transient sources within the unchanged original lifetime, and
retains original losses; any source gap makes its eventual exit nonzero even if
later epochs supplied records. Duration or SIGINT/SIGTERM is a local stop and
produces no fabricated service END. Protocol/configuration/clock-port/resource
failures remain explicit. Already emitted rows may precede a later failure.

Slow output pauses native reads. A synchronous stdout write or flush can delay
shutdown. The pinned C server's missing `MONITOR_END` and initial-filter bug
can prevent a complete result.
