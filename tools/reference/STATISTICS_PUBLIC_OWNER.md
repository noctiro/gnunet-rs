# Normal STATISTICS public-owner reference probe

The runner compares a public C STATISTICS caller and Rust `StatisticsHandle`
against the same local fixtures and a fresh official STATISTICS daemon.

## Invocation

```sh
cargo build -p gnunet-statistics-host --example statistics_public_owner --locked --offline
python3 tools/reference/statistics_public_owner.py \
  --reference /path/to/normal-statistics-build/build-result.json \
  --rust target/debug/examples/statistics_public_owner \
  --output target/statistics-public-owner/new-run
```

## Runtime scope

Use the official v0.29.1 `build_reference.py` receipt and a new output directory.
The runner uses private Unix and loopback IPv4/IPv6 listeners. The intentional
C crash case runs with core dumps disabled.

Each `COMMIT` batch runs before either driver advances. The Rust observer
can drop one drive future while retaining the handle's partial cursors, and
uses `CallbackContext` to cancel GET before the next co-buffered VALUE.
The runner feeds literal inputs to both callers and compares exact wire
output and ordered callbacks. `result.json` retains both traces and known
differences.

## Reference differences

- C watch persistence checks the VALUE UID high bit; official daemon WATCH_VALUE
  uses flag2. Rust preserves and interprets flag2 correctly. Both literal and real
  C daemon observations are retained.
- C reserved7 produces a source assertion diagnostic and still calls the watcher.
  Rust retains raw reserved/flags in the typed notification instead of pretending
  its diagnostic is byte-identical to a C source-line log.
- C canceled slots survive MQ recreation: fresh WID0/B is suppressed, fresh
  WID1/C reaches old B's callback. Rust uses fresh wire-to-logical mappings.
- Present valid UNIXPATH plus PORT0 but absent HOSTNAME reaches `strlen(NULL)`
  in C CLIENT. Rust can use the valid Unix endpoint safely. This C process's
  SIGSEGV is an expected diagnostic, not correct production behavior to copy.
- C immediate destroy calls an eligible current GET continuation synchronously;
  Rust queues it for the next drive. Final values agree, while API event ordering
  is explicitly checked and retained as a scheduling difference.

## Case inventory

Exact operation and case IDs are maintained in the
[STATISTICS catalog](../../spec/gnunet/api/statistics.json). Use `result.json`
to distinguish paired, C-only and untested cases.
