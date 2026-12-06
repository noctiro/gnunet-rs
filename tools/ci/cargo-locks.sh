#!/bin/sh
# Fetch or audit the lockfiles tracked by this checkout.
set -eu

valid=no
case "${1-}" in
    fetch)
        if [ "$#" -eq 1 ] || { [ "$#" -eq 2 ] && [ "$2" = --offline ]; }; then valid=yes; fi
        ;;
    audit)
        if [ "$#" -eq 3 ] && [ -n "$2" ] && [ -n "$3" ]; then valid=yes; fi
        ;;
esac
if [ "$valid" != yes ]; then
    printf 'usage: sh tools/ci/cargo-locks.sh fetch [--offline] | audit DATABASE OUTPUT\n' >&2
    exit 2
fi
root=$(git rev-parse --show-toplevel)
cd "$root"
locks=$(mktemp "${TMPDIR:-/tmp}/gnunet-locks.XXXXXXXX")
trap 'rm -f "$locks"' EXIT
trap 'exit 1' HUP INT TERM
# Finish reading the index before invoking Cargo; a partial listing is not a successful scan.
# The literal path requires the root lock; the glob also matches the root when
# there are no independent workspaces. Git emits each matching entry only once.
git ls-files --cached -z --error-unmatch -- Cargo.lock ':(glob)**/Cargo.lock' > "$locks"
xargs -0 sh -euc '
    for lock do
        for path in "$lock" "${lock%Cargo.lock}Cargo.toml"; do
            if [ ! -f "$path" ] || [ -L "$path" ]; then
                printf "expected regular workspace input: %s\n" "$path" >&2
                exit 1
            fi
        done
    done
' sh < "$locks"

case "$1" in
    fetch)
        xargs -0 -n 1 sh -euc '
            mode=$1
            manifest=${2%Cargo.lock}Cargo.toml
            printf "Checking locked dependencies: %s\n" "$manifest"
            exec cargo fetch --locked --manifest-path "$manifest" ${mode:+"$mode"}
        ' sh "${2-}" < "$locks"
        ;;
    audit)
        database=$2
        out=$3
        mkdir -p "$out"
        git -C "$database" rev-parse --verify HEAD > "$out/database-revision.txt"
        xargs -0 -n 1 sh -euc '
            lock=$3
            report=$2/$lock.json
            mkdir -p "${report%/*}"
            printf "Auditing %s\n" "$lock"
            status=0
            cargo-audit audit --db "$1" --no-fetch --file "$lock" --json --deny warnings > "$report" || status=1
            cat "$report"
            exit "$status"
        ' sh "$database" "$out" < "$locks"
        ;;
esac
