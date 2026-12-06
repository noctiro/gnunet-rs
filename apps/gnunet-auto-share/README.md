# Automatic sharing

`gnunet-auto-share` watches one directory and publishes stable files and
subdirectories through the GNUnet FS and DATASTORE services.

## Configuration

The command takes one directory and supports
`-a/--anonymity`, `-p/--priority`, `-r/--replication`,
`-d/--disable-creation-time`, `-D/--disable-extractor` and `-V/--verbose`.
Defaults are anonymity 1, priority 365, replication 1 and expiration on January
1 UTC two years after the current year. Regular files are indexed. The optional
`[auto-share] USERNAME` selects the process account before opening the source
or catalog.

Extraction selection is owned configuration passed to that same worker. `[FS] EXTRACTORS` is actually consumed; `--extractors CONFIG` overrides it. `-D` disables format extraction and automatic KSK extras. The exact configured
`-` value disables only the provider and built-in format probes; safe filename
and selected creation-date metadata and their automatic KSK tasks remain enabled. These controls are deliberately separate. Missing EXTRACTORS with no selected
library uses the bounded built-in profile; this is not libextractor's default
plugin list. Select an absolute standard native library with
`[fs-rust] EXTRACTOR_LIBRARY` or `--extractor-library ABSOLUTE-LIBRARY`. Configuration filenames use the ordinary configuration expansion; the command
line library argument is an explicit absolute native path. With that library,
missing EXTRACTORS requests its default plugins; a present configuration string
is passed unchanged to the standard plugin selection. A present non-`-` value
without a selected library fails before the worker starts; it is never silently
ignored. Missing libraries, symbols, callback bounds and observed provider
errors do not fall back to built-in success. Either provider-off selection avoids
resolving or loading an unused library path.

The file worker owns the extractor. Native plugins may block or allocate their
own memory beyond the Rust extraction buffers.

## Scanning and publication

A bounded worker builds sorted stat snapshots without reading file contents.
Preparation reads the source selected by the scan and rechecks its version
before and after encoding. Symlinks and special files are refused. An incomplete
scan does not signal deletion. Top-level `.auto-share*` names are excluded.

The catalog records the prepared content, keyword tasks and metadata bindings
before submission. It retains each version's directory while preparing,
recovering and accounting for its tasks, and checks that the catalog still names
that directory before publishing. On recovery, each task's locked WAL is
charged against the group budget before its contents are loaded or repaired.
The worker checks the original task IDs, artifacts and metadata. Tasks run
serially through FS and DATASTORE. A reported URI follows their successful
replies; availability and replication remain separate.

Unknown writes, orphan intents, fenced WALs and failed restoration isolate the
affected path. Safe retries reuse the original task. Deleting an input stops
new work for that input; it does not erase network content.

## Persistent state

By default, state is created in `.auto-share-rust` inside the watched directory.
For a read-only source or a source volume without durable directory names, put
the catalog and task files on a writable volume that can synchronize directory
names. Choose a dedicated child outside the source tree. Its parent must already
exist and be controlled by the publishing account. For example:

```ini
[auto-share-rust]
STATE_DIRECTORY = /var/lib/gnunet/auto-share/photos
```

```sh
gnunet-auto-share -c node.conf --initialize-state /mnt/photos
gnunet-auto-share -c node.conf /mnt/photos
```

Initialization creates the exact configured child and exits without starting
the publisher. Normal startup opens only the initialized state; missing or
damaged state is an error. The catalog is locked to one writer and bound to the
canonical source path and native directory identity. Replacing the source or
losing the catalog image does not initialize an empty catalog. Indexed files
must still be available at their original source paths after restart.

Keep the source and catalog separate, including through mount aliases, and
keep the mount topology stable while publishing. Startup checks the opened
directory trees before opening the catalog for writes. FreeBSD nullfs and
unionfs views are refused where the publisher needs comparable file identities.

The [catalog](../../adapters/fs-std/src/auto_share/catalog.rs) replaces its
image atomically and fences uncertain commits. Publication requires naming
barriers for the catalog, prepared version and tasks. Windows requires a
writable state directory on local NTFS; see
[anchored filesystem operations](../../adapters/native-std/API.md#anchored-filesystem-operations).

## Native lifecycle

The publisher runs in the foreground. Unix applies the configured process
identity; Windows verifies the primary-token account. Interruption or failure
retires active publication, joins the file worker and then disconnects the
resolver. Synchronous filesystem operations and native plugins may delay stop.

## Limits

Default bounds are explicit: 1024 historical top-level names, 4096 versions,
65536 scan objects, depth64, 8MiB name workspace, 256MiB input total, 4h maximum
scan spacing, 2s stability, 60s retries, 5min/group, 24h/source allocation,
64GiB logical retained-file quota with 8GiB pre-reservation/version, 64MiB group
plan/recovery-WAL budget and an 8MiB catalog image. Reservations do not allocate
physical disk. Completed/superseded files remain retained and quota-charged;
there is no silent GC of uncertainty. Exhaustion is an explicit error. The
`[auto-share-rust]` resource keys are `ENTRIES`, `VERSIONS`, `FAILURES`,
`SCAN_OBJECTS`, `SCAN_CHILDREN`, `SCAN_DEPTH`, `NAME_BYTES`, `SCAN_NAME_BYTES`,
`STABILITY`, `MIN_SCAN`, `MAX_SCAN`, `RETRY`, `OPERATION_TIMEOUT`,
`SOURCE_LIFETIME`, `RETAINED_BYTES`, `VERSION_RESERVATION`,
`EXTRACT_PROBE_BYTES`, `METADATA_ITEMS`, `METADATA_BYTES`, `KEYWORDS`,
`KEYWORD_BYTES`, `KEYWORD_TASKS`, and `GROUP_PLAN_BYTES`. Durations use the
standard configuration parser and must be positive and finite.
