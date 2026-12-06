# FS service

`gnunet-service-fs -c CONFIG` serves official FS IPC, a persistent file
index, on-demand indexed content and PILS LOC signatures. It uses the shared
[SERVICE options and startup](../../adapters/program-std/README.md#service-startup)
and the [FS host](../../adapters/fs-std/README.md).

## Configuration

Use `[fs]` for listeners and access policy, `[fs-rust] DIRECTORY` for the
private file index (default `${GNUNET_DATA_HOME}/fs/index-rust`), and
`[datastore]` and `[pils]` for dependency endpoints. `[PILS] PROFILE`
selects LOC signer's verification profile; `reference029` is the default.
`deterministic` selects the official conditional mode.
`lsd0014-text` selects the separate textual interpretation. The service
never falls back to another profile.

Configure the peer routes:

| Endpoint | Use | Disable |
| --- | --- | --- |
| `[cadet]` | Direct D/I queries to a known peer at anonymity zero | `[fs-rust] DIRECT_CADET=NO` |
| `[cadet]` | Serve D/I queries on `fs-block` from DATASTORE, including indexed blocks | `[fs-rust] SERVE_CADET=NO` or `[fs] MAX_CADET_CLIENTS=0` |
| `[core]` | GAP routing and serving for D/I/UBLOCK/ANY, including anonymity-zero CHK without a LOC target | `[fs-rust] GAP=NO` or `[fs] DISABLE_ANON_TRANSFER=YES` |
| `[dht]` | Anonymity-zero UBLOCK lookup and periodic publication | — |

`DISABLE_ANON_TRANSFER=YES` conflicts with explicit `GAP=YES`. CORE
discovery can start while a CADET or DHT request is pending. Results share
the original query's duplicate history; source loss does not restart the
query or extend its deadline. Positive anonymity does not fall back to DHT.

Example Unix configuration:

```ini
[fs]
UNIXPATH = /private/tmp/example-fs/fs.sock
UNIX_MATCH_UID = YES
[fs-rust]
DIRECTORY = /private/tmp/example-fs/index-rust
DIRECT_CADET = YES
GAP = YES
CADET_TIMEOUT = 30 s
SERVE_CADET = YES
CADET_SERVE_CHANNELS = 64
CADET_SERVE_BLOCK_BYTES = 64332
CADET_SERVE_IDLE_TIMEOUT = 120 s
CADET_SERVE_WRITE_TIMEOUT = 10 s
CADET_SERVE_DRAIN_TIMEOUT = 10 s
CADET_SERVE_RECORDS = 64
[datastore]
UNIXPATH = /private/tmp/example-fs/datastore.sock
[pils]
UNIXPATH = /private/tmp/example-fs/pils.sock
[cadet]
UNIXPATH = /private/tmp/example-fs/cadet.sock
HOSTNAME = localhost
PORT = 0
[core]
UNIXPATH = /private/tmp/example-fs/core.sock
```

## Resource settings

Internal `[fs-rust]` bounds include `MAX_CLIENTS=64`, `MAX_QUERIES=128`,
`SEEN_HASHES_PER_QUERY=256`, `INDEX_QUEUE=16` and `IO_SLICE_BYTES=65535`.
Queries allocate digest storage as they receive seen hashes or prepare replies.
`DATASTORE_TIMEOUT=10 s`, `RESCAN_INTERVAL=10 s`, `CADET_TIMEOUT=30 s` and
`DHT_QUERY_TIMEOUT=30 s` must be finite and nonzero. `DIRECT_CADET` defaults to YES;
its channel/route capacity is
`MAX_QUERIES`, with no whole-file network buffer. Index defaults are
`INDEX_MAX_ENTRIES=16384`, `INDEX_MAX_PATH_BYTES=16384`,
`INDEX_MAX_TOTAL_PATH_BYTES=64 MiB` and `INDEX_MAX_FILE_BYTES=256 GiB`. `MAX_BLOCK_BYTES` uses the pure FS default; `EXPIRE_UBLOCKS` defaults to NO. `SERVE_CADET` defaults to YES. Its channel bound is at most 1024 and also respects
official `MAX_CADET_CLIENTS` (default128, zero disables serving); the source record
bound is at most 4096. The default inbound block bound is the smaller of the
local block limit and 64332 bytes. Limits and idle timeout must be nonzero.

## GAP routing

GAP uses completed foreign payload writes as cover for positive anonymity.
`GAP_COVER_CLASSES=256` bounds cover groups and `GAP_COVER_WINDOW=1 s` sets
their lifetime. `GAP_MIX_QUEUE` defaults to routes times fanout plus return
paths, capped at 16384. With `[fs] DELAY=YES`, release delay is uniform up to
`GAP_MIX_MAX_DELAY_MS=1000` and must cover the configured window.

The default bounds are 64 neighbors, `MAX_QUERIES` routes, twice as many
return paths, 61456 block bytes, four retained input packets, 64 source rows
and fanout four. Set `GAP_NEIGHBORS`, `GAP_ROUTES`, `GAP_RETURN_PATHS`,
`GAP_BLOCK_BYTES`, `GAP_INPUT_PACKETS`, `GAP_SOURCE_RECORDS` and `GAP_FANOUT`
to override them. `GAP_RESIDENCE=60 s`, `GAP_QUERY_TIMEOUT=30 s` and
`GAP_SEND_TIMEOUT=10 s` are independent. `GAP_FILTER_BYTES=1 MiB` bounds
filter storage beyond 1024 inline bytes per route. See the
[GAP host API](../../adapters/fs-std/API.md#serving-and-routing) for peer
credit, queueing and retries.

Use `[peerstore]` to retain per-peer respect across restarts. The ledger
flushes every five minutes and on disconnect or graceful shutdown.
`[fs] CONTENT_CACHING` and `CONTENT_PUSHING` default to `YES`.
`MIN_MIGRATION_DELAY=100 ms` limits selection frequency. In `[fs-rust]`,
`GAP_CACHE_QUEUE=4` and `GAP_MIGRATION_QUEUE=8` each allow 1–64 rows;
`GAP_CACHE_BUSY_PAUSE` defaults to `5 s`.

## Readiness and shutdown

`READY fs DIRECTORY route-backend=... serve-backend=...` reports recovered
index and listener readiness. `LISTENING fs cadet source=...` reports the
local CADET port write. These do not confirm external dependencies or peer
delivery.

Shutdown stops admission, retires peer and local IPC, and joins the index
worker before reporting `STOPPED`. An admitted index operation keeps its
terminal result. Permanent DATASTORE loss triggers supervised exit; a
missing source file or bad record fails only its query. See the
[host API](../../adapters/fs-std/API.md) for cancellation and recovery.
