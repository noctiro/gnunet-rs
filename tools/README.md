# Development tools

Run these commands from the repository root.

## Task runner

Install `just` 1.52 or newer and a POSIX `sh` (Git Bash on Windows). Run `just`
from any checkout directory for the menu. Paths are relative to the repository
root. The optional runner uses the same Cargo, Python and platform commands as
the component guides. CI uses these tasks after preparing the host tools.

```sh
just build                         # CLI and foreground node
just release gnunet-node           # one optimized package
just cli --help
just run gnunet-hello-cli --help
just test gnunet-block -- --list
just verify runtime --log-dir target/ci/runtime
```

Use `just ref`, `just sdk` and `just ci` for grouped menus. Run
`just desktop --help` for package qualification and `just perf --help` for
[performance comparisons](performance/README.md#run-a-comparison).
`just xtask` accepts any workspace task and its arguments. Set Cargo environment
variables such as `CARGO_BUILD_JOBS=1` in the calling shell; recipes do not load
`.env` files. `just clean` runs `cargo clean` after confirmation, including any
saved reports in the Cargo target directory.

`just dev` needs Python 3.11+ and, on Windows, PowerShell 7 (`pwsh`). It runs
the debug node with private temporary state and IPC directories, ephemeral TCP
and UDP ports on `127.0.0.1`, and no upstream DNS. Use the printed IPC directory
while the node runs. Ctrl+C stops the node and removes its identity and data.
On Unix, a terminal hangup (`SIGHUP`) or `SIGTERM` triggers the same cleanup.
For persistent state or custom listeners, pass the
[foreground node options](../apps/gnunet-node/README.md#run) to `just node`.

## Checks and tests

Use the [test guide](../tests/README.md#verification-commands) to choose a verification profile.
[xtask](xtask/src/) runs Rust builds and workspace checks. Python handles C
builds, cross-language comparisons and evidence, using [shared helpers](rust_build/)
for Cargo outputs and source inputs. [Desktop CI tools](ci/desktop/) qualify
archives and services; [SDK consumers](ci/sdk-consumers/) test the packages
produced under [`platform/`](../platform/).

## Architecture checks

Run `cargo xtask check-deps` after changing dependencies and
`cargo xtask check-features` after changing feature wiring. To check one
production root, use `cargo xtask check-deps --package gnunet-node`: this
checks all declarations, then resolves only that root's profiled builds.

| Check | What it enforces | Rule source |
| --- | --- | --- |
| Declared dependencies | Identity, layer and permissions by dependency kind, including optional and target-specific normal edges. | [Inventory](xtask/src/checks/inventory.rs), [declared graph](xtask/src/checks/declared.rs) |
| Resolved production | Target-specific capabilities and excluded dependencies. Inactive targets resolve only the root package. | [Entry point rules](xtask/src/checks/production/policy.rs), [target inventory](xtask/src/checks/production/targets.rs) |
| Feature contracts | Isolated facade clients and CLI groups; CLI binaries and features match staging. | [Feature checks](xtask/src/checks/features.rs), [facade client catalog](xtask/src/checks/production/facade/catalog.rs), [CLI groups and binaries](xtask/src/profiles/cli.rs) |
| Portable graph (`check-noalloc`) | The embedded consumer's dependency graph stays within the allocation-free tier. | [Embedded check](xtask/src/checks.rs) |
| Lint policy (`check-lints`) | Workspace members inherit the lint table, edition and minimum Rust version. Portable libraries declare `no_std` and forbid unsafe code. | [Source check](xtask/src/checks.rs), [lint exceptions](../ARCHITECTURE.md#lint-exceptions) |
| Source index | Each implementation path in the [subsystem index](../spec/gnunet/conformance.json) names a nonempty file in the checkout and occurs once per owner. | [Path validation](xtask/src/conformance.rs) |

Follow the [layer rules](../ARCHITECTURE.md#layers) when updating the inventory.
Use the development inventory for dependencies used only by tests, examples
or benchmarks. The inventory permits no build dependencies.

Choose a rule for the relationship you need to protect:

| Relationship | Rule | Example |
| --- | --- | --- |
| What a package may call directly | `only_direct` checks immediate edges. Other packages may occur below a permitted edge. | The [base NAT host](xtask/src/checks/production/policy/nat.rs) calls runtime and types; runtime owns platform I/O. |
| What an operation brings into a build | Require or exclude packages and features throughout the resolved graph. | The [CADET local server](xtask/src/checks/production/policy/cadet.rs) handles IPC; its peer engine adds CORE and PILS. |
| Which features an operation may select | Check the exact features on the library in the resolved graph; choose which consumers the declaration rule covers. | The [DHT command rules](xtask/src/checks/production/policy/dht_client.rs) restrict GET to PILS identity-file access and reserve HELLO submission for its own command. |

The [declaration check](xtask/src/checks/production/consumers.rs) requires fixed
features and the features forwarded by each local feature to fit one permitted
profile, even outside the selected build. It follows renames, defaults, nested
features and weak forwarding (`dep?/feature`). `Selected` checks named consumers;
`All` covers every direct normal consumer; `Ordinary` lets unlisted consumers
request a subset of a common profile, as in the
[PILS rules](xtask/src/checks/production/policy/pils.rs).

`check-features` rejects missing or stale entries in the
[isolated library inventory](xtask/src/profiles.rs).

The [image rules](xtask/src/checks/production/policy/image.rs), staging and license
collection share the [node image selection](xtask/node/README.md#stage-a-system-image-input).

To inspect a failure, reproduce the reported package, target and features:

```sh
cargo tree -p PACKAGE --target TARGET --no-default-features --features SELECTION -e normal,no-proc-macro -f '{p} {f}'
```

For defaults, omit both feature flags; for an empty selection, keep only
`--no-default-features`. Use `-e normal` for inactive targets or empty
capabilities such as ABD, Scalarproduct and Compression without features.
Only the root package should appear for these selections. A reported path
shows how the root reaches the package; another parent in the same build
may have enabled the feature. [Package selection](xtask/src/cargo_selection.rs)
supplies the arguments for checks, builds and licenses.

## Dependency updates

After changing a dependency declaration or workspace dependency, run the same
locked input check as the CI source job: `sh tools/ci/cargo-locks.sh fetch`. Add
`--offline` when the dependencies are cached. If a lockfile is out of date,
run `cargo fetch --manifest-path <manifest>` for the reported manifest and check
again. This includes the independent consumer and tool workspaces.
Use `cargo update` for intentional registry version upgrades.
[Cargo configuration](../.cargo/config.toml) sets a three-day minimum publish
age for newly resolved registry versions. Existing lockfile entries remain
eligible, and CI uses `--locked` to build the reviewed versions.
`sh tools/ci/cargo-locks.sh audit DATABASE` checks each tracked lockfile for
RustSec advisories against a local [advisory database](https://github.com/RustSec/advisory-db)
checkout. CI fetches a fresh snapshot for the audit. Registry yanks are outside
this gate; Cargo applies them when resolving new dependencies.

## Official reference software

[Reference programs](reference/README.md) build official C software and run
individual interoperability comparisons. [CI reference tools](ci/reference/)
run those comparisons against each selected source and collect release evidence.
[External contract tools](external-contracts/README.md)
maintain operation and evidence data under [spec/gnunet](../spec/gnunet/README.md).

### C API inventory

[`extract.py`](api_inventory/extract.py) captures declarations from the
configured Meson build and Clang's typed AST. [`operations.py`](api_inventory/operations.py)
adds preprocessed installed translation units and optional exported symbols.
[`import_capture.py`](api_inventory/import_capture.py) checks header membership
and writes the versioned compact [catalog](../spec/gnunet/api/README.md).
[`statistics_inventory.py`](api_inventory/statistics_inventory.py) writes
the STATISTICS case definitions, which the runtime comparisons validate separately.
Run `python3 tools/api_inventory/check.py --self-test` to test the checker.

## Performance

The [performance guide](performance/README.md) covers C/Rust daemon, CLI,
peer traffic and heap allocation comparisons.
