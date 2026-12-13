#!/bin/sh
set -eu

inputs=platform/linux/nixos/ci-inputs.json
nixpkgs=$(jq -er '.nixpkgs | select(test("^[0-9a-f]{40}$"))' "$inputs")
overlay=$(jq -er '."rust-overlay" | select(test("^[0-9a-f]{40}$"))' "$inputs")
actual_system=$(nix-instantiate --eval --json --expr builtins.currentSystem | jq -er .)
if [ "${NIXOS_SYSTEM:-$actual_system}" != "$actual_system" ]; then
    printf 'Expected native Nix system %s, got %s\n' "$NIXOS_SYSTEM" "$actual_system" >&2
    exit 1
fi
printf 'nixpkgs=%s\nrust-overlay=%s\n' "$nixpkgs" "$overlay"
nix --version
exec nix-build --no-out-link --max-jobs 1 --cores 2 \
    -I "nixpkgs=https://github.com/NixOS/nixpkgs/archive/$nixpkgs.tar.gz" \
    -I "rust-overlay=https://github.com/oxalica/rust-overlay/archive/$overlay.tar.gz" \
    platform/linux/nixos/ci.nix
