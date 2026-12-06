# GNUnet on NixOS

The Nix package builds the Rust node, command-line tools and service assets
from the workspace lockfile. Its systemd module uses the shared Linux service
unit and stores peer identity and service state in `/var/lib/gnunet-node`.

## Enable the service

Import the module from a checkout or a pinned source in your NixOS configuration:

```nix
{
  imports = [ ./gnunet-rs/platform/linux/nixos/module.nix ];
  services.gnunet-rs.enable = true;
  # Optional: this directory contains hellos/*.hello files.
  # services.gnunet-rs.bootstrapDataDirectory = ./gnunet-bootstrap;
}
```

With a flake-based system configuration, declare the repository as a
`flake = false` input and import `platform/linux/nixos/module.nix` from it.

The build requires at least the Rust version in [Cargo.toml](../../../Cargo.toml).
If your Nixpkgs provides an older compiler, set
`nixpkgs.overlays = [ (import ./rust-overlay) ];` with a pinned `rust-overlay`
checkout next to your configuration. The package then uses the toolchain in
[rust-toolchain.toml](../../../rust-toolchain.toml). Use `services.gnunet-rs.package`
to select a different build of this package.

Apply the configuration with `sudo nixos-rebuild switch`. Use
`systemctl status gnunet-node.service` and `journalctl -u gnunet-node.service`
to inspect it. The module installs the CLI in the system profile and runs the
node as `gnunet`. Follow the [Linux service guide](../node/README.md) for private
Resolver access and service overrides. The node uses the packaged GNUnet
bootstrap [HELLO](../../../apps/gnunet-hello/README.md) by default. Set the
optional bootstrap directory to use administrator-selected HELLO files instead.
If you edit the contents of a directory at a mutable path, restart the service
to read the updated files. Changing the directory does not remove previously
imported contacts from peer storage.

Privileged network helpers are staged without elevated permissions. Use NixOS
`security.wrappers` for deployments that require them and set
`[PATHS] SUID_BINARY_PATH` to the directory containing the selected wrappers. See the
[optional service profiles](../../../tools/xtask/node/README.md#optional-service-profiles)
for the required permissions and network configuration.

## Run per-user services

Use the installed CLI as your ordinary user to run an independent ARM node.
ARM loads the package defaults from the Nix store and writes state and IPC
endpoints under the user's directories.

```sh
config="${XDG_CONFIG_HOME:-$HOME/.config}/gnunet.conf"
mkdir -p "$(dirname "$config")"
touch "$config"
gnunet-arm -c "$config" -s
gnunet-statistics -c "$config"
gnunet-arm -c "$config" -e
```

The package includes the GNU libc GNS NSS modules. The system module leaves
NSS policy unchanged: NixOS's default name service daemon runs under a separate
account and cannot use another user's private ARM endpoints or GNS config.
See the [GNS NSS loader contract](../../../adapters/gns-nss-std/README.md#loader-artifact-and-administrator-configuration).

## Build and qualify

For a standalone package, use `pkgs.callPackage ./platform/linux/nixos/package.nix { }`
with the same Nixpkgs and overlay. From the repository root on Linux, run the
installed package test using a Nixpkgs with a recent compiler:

```sh
nix-build --no-out-link platform/linux/nixos/test.nix
```

With an older Nixpkgs compiler, run `platform/linux/nixos/ci.nix` instead and
pass `-I rust-overlay=/path/to/rust-overlay`. The
[NixOS workflow](../../../.github/workflows/nixos.yml) uses the [pinned inputs](ci-inputs.json) and
tests boot readiness, private Resolver IPC, directory permissions, process
and socket cleanup, and identity across a service restart. The isolated VM
checks that the package contains the default HELLO and imports a private
fixture through the bootstrap directory override. It also runs ARM as an
ordinary user and checks on-demand STATISTICS activation and persistence.
The x86-64 and ARM64 VM runs are required by the main CI gate. The package
workflow can also be dispatched on its own.

Download both `nixos-vm-*` artifacts into separate directories named like the
artifacts. Record the receipt SHA-256 printed by each original job separately
from the downloads. From a clean checkout of that candidate, use Python 3
and Git to replay the retained evidence without Nix:

```sh
python3 -B platform/linux/nixos/qualification.py replay "$DOWNLOADS" \
    --revision "$CANDIDATE_COMMIT" \
    --receipt-sha256 "x86_64-linux=$X86_64_SHA256" \
    --receipt-sha256 "aarch64-linux=$AARCH64_SHA256"
```

The receipts bind the VM log and guest restart observations to the candidate,
the pinned build inputs, and the store identities recorded during the native
run. Qualify privileged helpers and official peer interoperability separately
on the intended deployment configuration.
