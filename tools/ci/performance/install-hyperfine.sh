#!/bin/sh
set -eu
prefix=${1:?private Hyperfine prefix required}
version=2.0.0
host=$(uname -sm)
# Use the checksums from the pinned upstream release assets.
case "$host" in
    'Linux x86_64')
        target=x86_64-unknown-linux-gnu
        digest=ae2beda2ac99c098427e4f755244552daf20e514422889cca6d44421e2d93c87
        ;;
    'Linux aarch64')
        target=aarch64-unknown-linux-gnu
        digest=f8244d1e17f8da23ee6b3ae2cdc04a6a185a450f6b74e09bff12e498038fcbc9
        ;;
    'Darwin x86_64')
        target=x86_64-apple-darwin
        digest=8afe204926afefa406ad320cef0672b739e5f676c623fbd6d43d779bacd684e3
        ;;
    'Darwin arm64')
        target=aarch64-apple-darwin
        digest=590b839cfea386b384ce0b42d16daf2910277cf30950656194bb3a5f20dea81e
        ;;
    'FreeBSD '*)
        exec cargo install hyperfine --locked --version "=$version" --root "$prefix" \
            --jobs "${CARGO_BUILD_JOBS:-1}"
        ;;
    *) printf 'Unsupported Hyperfine host: %s\n' "$host" >&2; exit 1 ;;
esac
asset="hyperfine-v$version-$target"
archive=$(mktemp "${TMPDIR:-/tmp}/gnunet-hyperfine.XXXXXXXX")
trap 'rm -f "$archive"' EXIT
trap 'exit 1' HUP INT TERM
curl --fail --silent --show-error --location --retry 2 \
    "https://github.com/sharkdp/hyperfine/releases/download/v$version/$asset.tar.gz" -o "$archive"
if [ "${host%% *}" = Darwin ]; then
    printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 -c
else
    printf '%s  %s\n' "$digest" "$archive" | sha256sum -c
fi
mkdir -p "$prefix/bin"
tar -xzf "$archive" -C "$prefix/bin" --strip-components 1 "$asset/hyperfine"
test "$("$prefix/bin/hyperfine" --version)" = "hyperfine $version"
