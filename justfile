set default-list
set positional-arguments

python := if os() == 'windows' { 'python' } else { 'python3' }

[doc('CI-specific platform tasks')]
mod ci 'tools/just/ci.just'
[doc('Build and compare official C programs')]
mod ref 'tools/just/ref.just'
[doc('Build and exercise platform SDKs')]
mod sdk 'tools/just/sdk.just'

[doc('Start a temporary loopback node; Ctrl+C stops it and removes its state')]
[group('develop')]
[no-exit-message]
dev:
    @exec {{ python }} -B tools/dev_node.py

[doc('Build the CLI and node, or one package followed by Cargo options')]
[group('develop')]
build *package_and_options:
    @if [ "$#" -eq 0 ]; then set -- gnunet-cli -p gnunet-node; fi; exec cargo build --locked -p "$@"

[doc('Build optimized programs with the same package selection as build')]
[group('develop')]
release *package_and_options:
    @if [ "$#" -eq 0 ]; then set -- gnunet-cli -p gnunet-node; fi; exec cargo build --locked --release -p "$@"

[doc('Run the default binary for a package')]
[group('develop')]
run package *args:
    @package=$1; shift; exec cargo run --locked -p "$package" -- "$@"

[doc('Run gnunet-cli (default: help)')]
[group('develop')]
cli *args:
    @if [ "$#" -eq 0 ]; then set -- --help; fi; exec cargo run --locked -p gnunet-cli -- "$@"

[doc('Run gnunet-node with explicit configuration (default: help)')]
[group('develop')]
node *args:
    @if [ "$#" -eq 0 ]; then set -- --help; fi; exec cargo run --locked -p gnunet-node -- "$@"

[doc('Format the main Cargo workspace')]
[group('develop')]
fmt:
    @cargo fmt --all

[doc('Generate workspace library documentation')]
[group('develop')]
doc:
    @cargo doc --workspace --lib --all-features --no-deps --locked

[confirm('Remove Cargo output and reports in the target directory?')]
[doc('Clean Cargo build output, including any reports under target/')]
[group('develop')]
clean:
    @cargo clean

[doc('Check formatting, architecture, lint policy and external status')]
[group('verify')]
check *options:
    @cargo xtask verify source "$@"

[doc('Run workspace tests, or test one package with optional filters and flags')]
[group('verify')]
test *package_and_options:
    @if [ "$#" -eq 0 ]; then exec cargo xtask verify test; fi; exec cargo test --locked -p "$@"

[doc('Run native Clippy and rustdoc checks')]
[group('verify')]
lint:
    @cargo xtask verify lint

[doc('Run an xtask verification profile (default: all); accepts --log-dir PATH')]
[group('verify')]
verify *profile_and_options:
    @cargo xtask verify "$@"

[doc('Run any workspace xtask, including check-deps and check-features')]
[group('verify')]
xtask +args:
    @cargo xtask "$@"

[doc('Run Python controls or list suites with --list')]
[group('verify')]
tools *args:
    @exec {{ python }} -B tools/check_tools.py "$@"

[doc('Check every lockfile: fetch [--offline] or audit DATABASE')]
[group('verify')]
locks command *args:
    @exec sh tools/ci/cargo-locks.sh "$@"

[doc('Run a workload against an existing C build; use --help or WORKLOAD --plan')]
[group('performance')]
perf *args:
    @if [ "$#" -eq 0 ]; then set -- --help; fi; exec {{ python }} -B tools/ci/performance/run_suite.py "$@"

[doc('Render or strictly check comparison results')]
[group('performance')]
perf-summary +args:
    @exec {{ python }} -B tools/performance/compare/summary.py "$@"

[doc('Stage a desktop prefix with --output PATH')]
[group('package')]
stage +args:
    @cargo xtask stage-node "$@"

[doc('Stage an image with --target TRIPLE --output PATH')]
[group('package')]
image +args:
    @cargo xtask stage-node-image "$@"

[doc('List the desktop matrix, package or qualify a native archive')]
[group('package')]
desktop +args:
    @exec {{ python }} -I -B tools/ci/desktop "$@"

[doc('Build and test the NixOS service with the pinned CI inputs')]
[group('package')]
nixos:
    @exec sh platform/linux/nixos/check.sh
