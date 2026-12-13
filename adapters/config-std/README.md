# Host configuration

`gnunet-config` implements GNUnet host configuration APIs and the
`gnunet-config-diff` command in safe Rust. The ordinary `gnunet-config` binary
is composed in `gnunet-program-host`. This crate forbids unsafe code; OS calls
that require unsafe code belong to `gnunet-native`.

## Configuration API

```rust
use gnunet_config::{Configuration, Error};
let mut configuration = Configuration::default();
configuration.deserialize(b"[statistics]\nPORT = 2087\n", None)?;
assert_eq!(configuration.get(b"STATISTICS", b"PORT"), Some(b"2087".as_slice()));
# Ok::<(), Error>(())
```

`new` / `default` construct an empty convenience configuration, as above. `create(Arc<ProjectData>, Limits)` implements the official project-aware
constructor: it discovers installation paths and creates the eight automatic
PATHS entries. `with_installation` accepts an explicit installation context for
embedding. Project metadata remains associated with duplicates and diffs.

Packages with a fixed installation prefix can set `GNUNET_BUILD_PREFIX` to an
absolute path at Cargo build time. This keeps the installation paths tied to the
package when a system profile links its commands into a shared `bin` directory.
The runtime `GNUNET_PREFIX` override still takes precedence.

For files, `parse(path)` follows official include directives. `load_from`
loads sorted `.conf` entries in one defaults directory. `load(main)` selects
the project defaults directory, honoring the base-config environment override,
then loads an optional main file and supplies DEFAULTCONFIG if absent. `load_explicit(defaults, main)` is the explicit-directory convenience API. `ProjectData::default_filename` follows the pinned XDG, user and system-file
precedence and distinguishes an unset environment variable from an empty one.

Names and values remain opaque bytes, with ASCII case-insensitive section/key
lookup and the original newest-created-first list order. Values are raw unless
an explicit typed or filename accessor is used. Empty values exist; setting
`None` leaves a removed-value tombstone. Scalar APIs support official decimal,
floating point, size/time, YES/NO, choice and Crockford byte settings. Filename
lists preserve the pinned escaping/tokenization rules. Use `iterate_value_filenames`
to inspect borrowed tokens one at a time. Returning `false` stops the scan with
`Error::IterationAborted`. Use `filenames` to retain an owned list instead.

Use `get_optional_number`, `get_optional_size`, `get_optional_time` or
`get_optional_yesno` when a service supplies a default. These methods look up
the option once and keep conversion errors separate from absence. For a native
count or byte size, pass the result to `usize_or`, for example
`usize_or(config.get_optional_size(section, key)?, default)?`. A present
value that exceeds `usize` fails rather than selecting the default. The
service still owns its defaults, ranges and combinations of settings.

## Filename contexts and includes

`get_path` uses the process's read-only environment. `get_filename`,
`expand_dollar`, `expand_filename` and `parse_with_environment` can use a supplied
`Environment` for isolated deployments/tests. Dollar expansion checks PATHS
before environment variables, preserves undefined references and supports braced
defaults. A variable already being expanded is undefined for that nested term,
so its default is used or the reference stays literal. Empty and recursive terms
do not prevent later expressions from expanding. Global environment is unchanged.

Unix filenames preserve native bytes. Windows paths retain drive, UNC and
verbatim namespaces; PATH discovery handles quoted entries and `.exe` anchors.
`Environment::absolute_path` resolves relative names using the supplied context.
Its default refuses another drive's relative path without an explicit drive
context. `ProcessEnvironment` uses native current-drive resolution and queries
the primary-token user's profile directory when HOME is absent. No lookup
changes the process environment or current directory. Configuration text uses
UTF-8 on Windows; unrepresentable native names fail instead of being replaced.

`@INLINE@` resolves relative to the canonical source target. `@INLINE-MATCHING@`
uses GNUnet's own limited wildcard matcher and sorted precedence, not shell glob
rules. `@INLINE-SECRET@ section file` imports only that section's final entries,
retains every source definition when diagnostics are enabled, prohibits nested
directives, and records inaccessible secret files without inventing values.

## Diagnostics and publication

Enable diagnostics before loading to retain ordered `Definition` and `FileSource`
records. Diagnostic serialization includes installation paths, definitions,
include ancestry and native secret-file ownership details (Unix account/mode or
Windows owner SID/attributes). `clean_file`
conditionally removes redundant physical assignment lines,
preserving effective values, comments, includes, permissions and other bytes. It refuses source changes. `serialize` and `write` use official INI text;
writes prepare a fully synced sibling file and follow existing symlink targets.
Unix replacements stage their contents with owner-only permissions before
applying the destination's mode bits and renaming. Windows creates
the sibling with a protected DACL granting only the process-token user full
control. Existing files use native replacement with destination ACL preservation;
new files use a move that refuses a raced-in destination. No ACL-error fallback
is used. Windows publication failure returns `Error::Publication` with the
original error, destination and prepared-file names. The destination may have
changed; inspect both names before retrying. Any surviving prepared file is
retained. Other preparation failures clean up the sibling. This is a file-content
publication contract, not a parent-directory crash-durability guarantee.

`update_section_in_file` applies a section's values to the current main file.
It edits effective local assignments and overrides inherited values in the main
file, preserving comments and include directives. It refuses to publish changes
to a secret section and skips replacement if every proposed value already matches.
The original bytes are checked before replacement; coordinating concurrent
writers across that check and rename requires external synchronization.

`duplicate`, `diff`, section removal and dirty-state operations
follow the pinned reference behavior. Selected-section and filename iterators,
abortable filename callbacks, cleanup notifications, parse-and-run callbacks,
and first-use binary-path caches are available as explicit APIs.

## Command integration

`ConfigSettings` and `run_tool` expose configuration-tool operations with
bounded stdout/stderr buffers. The binaries support queries, typed filename
output, section listing, diagnostics, rewriting, diffs, cleaning, RAM input and
the project installation/version profile. The exclusive backend query returns
the official status 77 when no Rust backend is registered; it never treats an
installed C plugin as a Rust backend. The ordinary configuration command selects
the existing ProgramHost logger for `-L` / `-l` and the GNUnet logging environment. Configuration diagnostics use the same borrowed observer route. Explicit process
stderr ownership sends ordinary command errors and section-list headings to the
selected file as well as admitted log records. Configuration, logging and output
failures remain independently available in the command report. Library callers
can prepare a command and execute it with an explicit diagnostic observer; the
unobserved helper refuses logging requests it cannot own. Other unsupported host
requests return an error. `-E` reproduces the pinned C preprocessor-defined
test, including the normal profile's defined macro with value zero. It does
not assert that experimental features are enabled.

## Limits and reference behavior

`Limits` explicitly bounds input bytes, total bytes, file provenance, include
ancestry, section/key counts, definition history, values, glob inspection and
expansion. A capacity error is not success or a truncated configuration. Like
the C parser, accepted earlier assignments remain applied if a later line fails. Applications needing transactional loading can parse a separate configuration
and publish it only after success.

See [UPSTREAM.md](UPSTREAM.md) for source quirks and reference commands, and
[testing](../../tests/README.md) for native and official C comparison groups.

## Caller-owned output namespaces

Use `Configuration::serialize_bounded` when the destination has a smaller
byte budget. It checks the size of the escaped INI before allocating the
image. A caller-only excess returns `Ok(None)`; exceeding the configuration's
own limit still returns `Error::Capacity`.

`Configuration::write_serialized_in` publishes bytes from this owner's serializer
relative to an original native directory and exact child name. The caller owns
administrative namespace exclusion and supplies its original target/deadline
fence. This entry performs no filename expansion, parent creation or symlink
resolution. Native private permissions apply to new output. Its receipt retains
the published object and the directory-barrier result. Windows flushes the original
file after publication. Failures retain publication uncertainty, writer close and
original temporary cleanup. [Publication contract](../native-std/API.md#anchored-filesystem-operations)
