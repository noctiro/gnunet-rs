#!/bin/sh
# Run within the disposable guest, as the ordinary build user.
set -eu
selection=${1:?Performance workload required}
suite=${2:?Performance suite required}
plan() { python3 -B tools/ci/performance/matrix.py freebsd-plan "$selection" "$suite" "$1"; }
options=$(plan reference-options)
reports=$(plan reports)
tools=$(plan tools)

output=$PWD/target/ci/performance
mkdir -p "$output/build"
freebsd-version -kru > "$output/build/host-os.txt"
uname -a > "$output/build/host-kernel.txt"
sysctl hw.model hw.ncpu hw.physmem > "$output/build/host-cpu.txt"
pkg info > "$output/build/system-packages.txt"
rustc -vV > "$output/build/rustc.txt"
cc --version > "$output/build/cc.txt"
git rev-parse HEAD > "$output/build/rust-revision.txt"

reference=$(mktemp -d "$TMPDIR/gnunet-reference.XXXXXX")
retain_reference() {
    for directory in dependencies result; do
        for file in "$reference/$directory/"*.log "$reference/$directory/"*-result.json; do
            if [ -f "$file" ]; then cp "$file" "$output/reference/$directory/"; fi
        done
    done
    meson_log=$reference/result/build/meson-logs/meson-log.txt
    if [ -f "$meson_log" ]; then cp "$meson_log" "$output/reference/result/"; fi
}
mkdir -p "$output/reference/dependencies" "$output/reference/result"
trap retain_reference EXIT

meson=$(command -v meson)
ninja=$(command -v ninja)
jobs=$CARGO_BUILD_JOBS
reference_cppflags="-I/usr/local/include${CPPFLAGS:+ $CPPFLAGS}"
reference_ldflags="-L/usr/local/lib${LDFLAGS:+ $LDFLAGS}"
CPPFLAGS=$reference_cppflags LDFLAGS=$reference_ldflags \
    python3 -B tools/reference/bootstrap_dependencies.py --output "$reference/dependencies" \
    --meson "$meson" --ninja "$ninja" --jobs "$jobs"
python3 -B tools/reference/checkout.py --submodules "$reference/source"
set -f
set -- $options
set +f
CPPFLAGS=$reference_cppflags LDFLAGS=$reference_ldflags \
    python3 -B tools/reference/build_reference.py --source "$reference/source" "$@" \
    --build-type release \
    --output "$reference/result" --prefix "$reference/prefix" --deps-prefix "$reference/dependencies/prefix" \
    --meson "$meson" --ninja "$ninja" --jobs "$jobs"

status=0
set --
case " $tools " in
    *' hyperfine '*)
        if sh tools/ci/performance/install-hyperfine.sh "$reference/hyperfine"; then
            set -- --hyperfine "$reference/hyperfine/bin/hyperfine"
        else
            status=$?
        fi
        ;;
esac
receipt=$reference/result/build-result.json
case "$suite" in
    ipc)
        python3 -B tools/ci/performance/local_ipc.py --native --require-cli --reference "$receipt" --output "$output" "$@" || status=1
        ;;
    fs)
        python3 -B tools/ci/performance/fs_cases.py --workload "$selection" \
            --reference "$receipt" --output "$output" "$@" || status=1
        ;;
    cli)
        if [ "$#" -ne 0 ]; then
            python3 -B tools/ci/performance/cli_cases.py --workload "$selection" \
                --reference "$receipt" --output "$output" "$@" || status=1
        fi
        ;;
esac
set --
set -f
for report in $reports; do set -- "$@" "$output/$report"; done
set +f
python3 -B tools/performance/compare/summary.py --require-primary-metrics "$@" > "$output/summary.md" || status=1
exit "$status"
