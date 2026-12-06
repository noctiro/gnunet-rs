#!/bin/sh
set -eu
cargo install hyperfine --locked --version '=2.0.0' --root "${1:?private Hyperfine prefix required}" \
    --jobs "${CARGO_BUILD_JOBS:-1}"
