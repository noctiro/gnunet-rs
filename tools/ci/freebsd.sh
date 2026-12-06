#!/bin/sh
# Run inside the VM as an ordinary user, from the repository root.
set -eu
workload=${1:?FreeBSD workload required}
host=${2:?Native FreeBSD Rust host required}
# Bound concurrent rustc and linker memory inside the native test VM.
export TMPDIR=/tmp CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export RUSTDOCFLAGS='-D warnings' PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=
rustup-init -y --profile minimal --default-toolchain none
. "$HOME/.cargo/env"
# Repository selection must include the manifest's components, not just its channel.
unset RUSTUP_TOOLCHAIN
EXPECTED_RUST_HOST="$host" sh tools/ci/setup-rust.sh
case "$workload" in
    native) ;;
    performance) exec sh tools/ci/performance/freebsd.sh "${3:?Performance workload required}" "${4:?Performance suite required}" ;;
    native-reference)
        case ${3:?Publication selection required} in
            true) set -- --include-published ;;
            false) set -- ;;
            *) exit 2 ;;
        esac
        export CPPFLAGS="-I/usr/local/include${CPPFLAGS:+ $CPPFLAGS}"
        export LDFLAGS="-L/usr/local/lib${LDFLAGS:+ $LDFLAGS}"
        exec python3 -B tools/ci/reference/native_daemons.py --output target/ci/native-reference \
            --host "$host" --meson "$(command -v meson)" --ninja "$(command -v ninja)" "$@"
        ;;
    package)
        export CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_STRIP=symbols
        exec python3 -I -B tools/ci/desktop package --output "${3:?Desktop archive path required}"
        ;;
    *) exit 2 ;;
esac
# Keep native snapshot context with the copied test diagnostics. Probe failures
# remain visible without replacing the result of the actual workspace checks.
platform_probe() {
    printf '\n$'
    for probe_argument in "$@"; do
        printf ' %s' "$probe_argument"
    done
    printf '\n'
    if "$@"; then
        :
    else
        probe_status=$?
        printf 'probe exit status: %s\n' "$probe_status"
    fi
}
mkdir -p target/ci/native
{
    platform_probe uname -sr
    platform_probe freebsd-version -kru
    platform_probe id -u
    platform_probe pwd -P
    platform_probe df -T "$TMPDIR" .
    platform_probe mount -p
    platform_probe sysctl hw.physmem
    platform_probe sysctl vfs.timestamp_precision
    platform_probe git rev-parse HEAD
    platform_probe git status --porcelain --untracked-files=no
    platform_probe rustc -Vv
} > target/ci/native/platform.log 2>&1
cat target/ci/native/platform.log
sh tools/ci/cargo-locks.sh fetch
status=0
run_check() {
    "$@" || { code=$?; [ "$status" -ne 0 ] || status=$code; }
}
run_check python3 -B tools/check_tools.py
run_check cargo xtask verify native-checks --log-dir target/ci/native
run_check cargo xtask verify test --log-dir target/ci/native
exit "$status"
