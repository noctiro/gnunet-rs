#!/bin/sh
# Run from the repository root with the repository Rust toolchain installed.
set -eu

if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --offline ]; }; then
    printf 'usage: sh tools/ci/fetch-locked.sh [--offline]\n' >&2
    exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
git ls-files -z -- Cargo.lock '**/Cargo.lock' |
    xargs -0 -n 1 sh -euc '
        mode=$1
        manifest=${2%Cargo.lock}Cargo.toml
        printf "Checking locked dependencies: %s\n" "$manifest"
        exec cargo fetch --locked --manifest-path "$manifest" ${mode:+"$mode"}
    ' sh "${1-}"
