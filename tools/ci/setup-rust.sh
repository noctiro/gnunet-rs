#!/bin/sh
# Provision a disposable CI host from rustup's complete repository manifest.
set -eu

cargo_home=${CARGO_HOME:-$HOME/.cargo}
if command -v cygpath >/dev/null 2>&1; then
    cargo_home=$(cygpath -au "$cargo_home")
else
    case "$cargo_home" in /*) ;; *) cargo_home="$PWD/$cargo_home" ;; esac
fi
cargo_bin="$cargo_home/bin"
export PATH="$cargo_bin:$PATH"
unset RUSTUP_TOOLCHAIN

if [ -n "${EXPECTED_RUST_HOST:-}" ]; then
    # rustc reports its selected toolchain's host, even under emulation.
    runner_arch=${GNUNET_CI_RUNNER_ARCH:-$(uname -m)}
    case "$runner_arch" in
        X64|amd64) native_arch=x86_64 ;;
        ARM64|arm64) native_arch=aarch64 ;;
        *) native_arch=$runner_arch ;;
    esac
    if [ "$native_arch" != "${EXPECTED_RUST_HOST%%-*}" ]; then
        printf 'Rust host %s requires a matching native architecture; found %s\n' "$EXPECTED_RUST_HOST" "$runner_arch" >&2
        exit 1
    fi
    rustup set default-host "$EXPECTED_RUST_HOST"
fi
rustup toolchain install --no-self-update
active=$(rustup show active-toolchain)
RUSTUP_TOOLCHAIN=${active%% *}
export RUSTUP_TOOLCHAIN

version=$(rustc -vV)
printf '%s\n' "$version"
host=$(printf '%s\n' "$version" | sed -n 's/^host: //p')
if [ -n "${EXPECTED_RUST_HOST:-}" ] && [ "$host" != "$EXPECTED_RUST_HOST" ]; then
    printf 'expected native Rust host %s, got %s\n' "$EXPECTED_RUST_HOST" "$host" >&2
    exit 1
fi
if [ -n "${EXTRA_RUST_TARGETS:-}" ]; then
    printf '%s\n' "$EXTRA_RUST_TARGETS" | tr ',' ' ' | xargs rustup target add --
fi
cargo clippy --version
cargo fmt --version

if [ -n "${GITHUB_ENV:-}" ]; then
    printf 'RUSTUP_TOOLCHAIN=%s\n' "$RUSTUP_TOOLCHAIN" >> "$GITHUB_ENV"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    if command -v cygpath >/dev/null 2>&1; then
        cargo_home=$(cygpath -am "$cargo_home")
    fi
    printf '%s\n' 'cache-paths<<CARGO_CACHE_PATHS' "$cargo_home/registry/index" \
        "$cargo_home/registry/cache" "$cargo_home/git/db" CARGO_CACHE_PATHS >> "$GITHUB_OUTPUT"
fi
if [ -n "${GITHUB_PATH:-}" ]; then
    if command -v cygpath >/dev/null 2>&1; then
        cargo_bin=$(cygpath -w "$cargo_bin")
    fi
    printf '%s\n' "$cargo_bin" >> "$GITHUB_PATH"
fi
