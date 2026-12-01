# Development tools

Run development tools from the repository root. Generated logs, transcripts,
build receipts and performance results belong under `target/`.

## Checks and tests

The [test guide](../tests/README.md) documents `cargo xtask verify` groups and CI.
[xtask](xtask/src/) owns workspace, dependency and feature checks.
`python3 -B tools/check_tools.py --list` lists Python tool controls.

Keep Rust build contracts in `xtask`. The small [CI bootstrap](ci/setup-rust.sh)
delegates toolchain selection to `rustup`. Python tools own C reference builds,
cross-language orchestration, corpora and evidence processing; they use the real
Rust workspace rather than duplicate its Cargo configuration.

## Dependency updates

After changing a dependency declaration or workspace dependency, run the same
locked input check as CI: `sh tools/ci/fetch-locked.sh`. Add `--offline` when
the dependencies are cached. If a lockfile is out of date, refresh it with
`cargo fetch --manifest-path <manifest>` for the reported manifest and rerun
the check. This includes the independent consumer and tool workspaces.
Use `cargo update` for intentional registry version upgrades.
[Cargo configuration](../.cargo/config.toml) sets a three-day minimum publish
age for newly resolved registry versions. Existing lockfile entries remain
eligible, and CI uses `--locked` to build the reviewed versions.

## Official reference software

[Reference programs](reference/README.md) document isolated official C builds and
interoperability profiles. [API inventory tools](api_inventory/README.md) extract
reference interfaces. [External contract tools](external-contracts/README.md)
maintain operation and evidence data under [spec/gnunet](../spec/gnunet/README.md).

## Performance

The [framing harness](performance/framing/README.md) records comparable framing
measurements. Measurement scope and reproduction inputs belong with each runner;
results remain generated artifacts.
