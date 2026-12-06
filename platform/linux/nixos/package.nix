{
  lib,
  stdenv,
  rustc,
  rustPlatform,
  makeRustPlatform,
  rust-bin ? null,
  nix-gitignore,
  iproute2,
  iptables,
  procps,
}:
let
  root = ../../..;
  manifest = (builtins.fromTOML (builtins.readFile (root + "/Cargo.toml"))).workspace.package;
  rust =
    if rust-bin == null then
      rustc
    else
      rust-bin.fromRustupToolchainFile (root + "/rust-toolchain.toml");
  platform =
    if rust-bin == null then
      rustPlatform
    else
      makeRustPlatform {
        cargo = rust;
        rustc = rust;
      };
in
assert lib.assertMsg (
  stdenv.buildPlatform == stdenv.hostPlatform && stdenv.hostPlatform.isLinux
) "gnunet-rs requires a native Linux builder";
assert lib.assertMsg (lib.versionAtLeast rust.version manifest.rust-version)
  "gnunet-rs requires Rust ${manifest.rust-version} or newer; add rust-overlay to use the repository toolchain";
platform.buildRustPackage {
  pname = "gnunet-rs";
  inherit (manifest) version;
  src = nix-gitignore.gitignoreSource [ "/result*" ] root;
  cargoLock.lockFile = root + "/Cargo.lock";

  env = {
    CARGO_NET_OFFLINE = "true";
    CARGO_PROFILE_RELEASE_STRIP = "symbols";
    GNUNET_BUILD_LINUX_IP = lib.getExe' iproute2 "ip";
    GNUNET_BUILD_LINUX_IPTABLES = lib.getExe' iptables "iptables";
    GNUNET_BUILD_LINUX_IP6TABLES = lib.getExe' iptables "ip6tables";
    GNUNET_BUILD_LINUX_SYSCTL = lib.getExe' procps "sysctl";
  };

  buildPhase = ''
    runHook preBuild
    for tool in "$GNUNET_BUILD_LINUX_IP" "$GNUNET_BUILD_LINUX_IPTABLES" \
      "$GNUNET_BUILD_LINUX_IP6TABLES" "$GNUNET_BUILD_LINUX_SYSCTL"; do
      if [ ! -x "$tool" ]; then
        echo "Required Linux executable is missing: $tool" >&2
        exit 1
      fi
    done
    export GNUNET_BUILD_PREFIX="$out"
    export CARGO_BUILD_JOBS="$NIX_BUILD_CORES"
    cargo xtask stage-node --output "$TMPDIR/gnunet-node" \
      --install-prefix "$out"
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp -a "$TMPDIR/gnunet-node/." "$out/"
    install -Dm644 "$out/share/gnunet/service/gnunet-node.service" \
      "$out/lib/systemd/system/gnunet-node.service"
    runHook postInstall
  '';

  # test.nix exercises the installed prefix and module in a NixOS VM.
  doCheck = false;

  meta = {
    description = "Native Rust implementation of GNUnet";
    homepage = "https://github.com/noctiro/gnunet-rs";
    license = lib.licenses.mpl20;
    platforms = lib.platforms.linux;
    mainProgram = "gnunet-node";
  };
}
