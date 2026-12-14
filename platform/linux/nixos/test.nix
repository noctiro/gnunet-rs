{
  pkgs ? import <nixpkgs> { },
  package ? pkgs.callPackage ./package.nix { },
}:
let
  arm64 = pkgs.stdenv.hostPlatform.isAarch64;
  bootstrapSubdir = "approved%peers";
  bootstrapData = pkgs.runCommand "gnunet-bootstrap-test" { } ''
    install -Dm644 ${../../../crates/gnunet-hello/tests/fixtures/normal.url} \
      "$out/${bootstrapSubdir}/hellos/test.hello"
  '';
in
pkgs.testers.runNixOSTest {
  name = "gnunet-rs";
  # Allow software emulation when the native Linux runner has no KVM.
  requiredFeatures.kvm = false;
  globalTimeout = if arm64 then 900 else 600;

  nodes.machine = { config, lib, ... }: {
    imports = [ ./module.nix ];
    virtualisation.restrictNetwork = true;
    virtualisation.qemu.virtioKeyboard = lib.mkIf arm64 false;
    systemd.units = lib.mkIf arm64 (
      let
        consoleDevices = builtins.filter (lib.hasSuffix ".device") config.systemd.services.backdoor.requires;
      in
      lib.genAttrs consoleDevices (_: {
        overrideStrategy = "asDropin";
        text = ''
          [Unit]
          JobRunningTimeoutSec=600s
        '';
      })
    );
    services.gnunet-rs = {
      enable = true;
      inherit package;
      bootstrapDataDirectory = "${bootstrapData}/${bootstrapSubdir}";
    };
    users.users.arm-test.isNormalUser = true;
    networking.hosts."192.0.2.42" = [ "gnunet-resolver-test.invalid" ];
    environment.etc."gnunet-node/node-client.conf".text = ''
      [resolver]
      UNIXPATH = /run/gnunet-node/resolver

      [peerstore]
      UNIXPATH = /run/gnunet-node/peerstore
    '';
    environment.etc."gnunet-node/arm-test.conf".text = ''
      [PATHS]
      GNUNET_USER_RUNTIME_DIR = /run/gnunet-arm-test

      [arm]
      START_USER_SERVICES = YES

      [peerstore]
      USE_INCLUDED_HELLOS = NO

      [statistics]
      RUN_PER_USER = YES
    '';
  };

  testScript = ''
    import re

    unit = "gnunet-node.service"
    state = "/var/lib/gnunet-node"
    ipc = "/run/gnunet-node"
    node_cli = "runuser -u gnunet -- /run/current-system/sw/bin"
    node_config = "-c /etc/gnunet-node/node-client.conf"

    def events() -> list[str]:
        machine.succeed("journalctl --sync")
        return machine.succeed(
            f"journalctl -b -u {unit} -o cat --no-pager"
        ).splitlines()

    def check_ready() -> str:
        machine.wait_for_unit(unit)
        machine.succeed(f"test $(systemctl show {unit} -p Type --value) = notify")
        machine.succeed(f"test -S {ipc}/resolver")
        for directory in (state, ipc):
            assert machine.succeed(f"stat -c %U:%G:%a {directory}").strip() == "gnunet:gnunet:700"
        address = machine.succeed(
            f"{node_cli}/gnunet-resolver {node_config} gnunet-resolver-test.invalid"
        )
        assert address.splitlines() == ["192.0.2.42"], address
        hellos = machine.succeed(
            f"{node_cli}/gnunet-hello {node_config} --dump-hellos --duration-ms 10000"
        )
        assert "|- a://first" in hellos.splitlines(), hellos
        line = [entry for entry in events() if entry.startswith("READY ")][-1]
        match = re.fullmatch(r"READY ([0-9a-f]{64}) tcp=none udp=none", line)
        assert match is not None and match[1] != "0" * 64, line
        return match[1]

    def check_stop() -> int:
        pid = machine.succeed(f"systemctl show {unit} -p MainPID --value").strip()
        assert int(pid) > 1, pid
        machine.succeed(f"systemctl stop {unit}")
        for property_name, value in (("Result", "success"), ("ExecMainStatus", "0")):
            assert machine.succeed(
                f"systemctl show {unit} -p {property_name} --value"
            ).strip() == value
        machine.succeed(f"test ! -e {ipc} && test -f {state}/peer.key && test ! -e /proc/{pid}")
        return int(pid)

    def check_user_arm() -> None:
        owner = "arm-test"
        private = "/run/gnunet-arm-test"
        profile = f"runuser -u {owner} -- /run/current-system/sw/bin"
        config = "-c /etc/gnunet-node/arm-test.conf"
        arm = f"{profile}/gnunet-arm {config} -T '20 s' -q"
        statistics = f"{profile}/gnunet-statistics {config} -s nixos-package -n restart -q"
        machine.succeed(f"install -d -m 0700 -o {owner} {private}")

        def status() -> str:
            row = [line for line in machine.succeed(f"{arm} -I -a").splitlines()
                   if line.startswith("statistics (")]
            assert len(row) == 1, row
            return row[0]

        for first in (True, False):
            machine.succeed(f"{arm} -O -E -s")
            try:
                machine.wait_until_succeeds(f"test -S {private}/arm && test -S {private}/statistics")
                before = status()
                assert before == "statistics (binary='gnunet-service-statistics', status=stopped)", before
                if first:
                    assert machine.succeed(statistics) == ""
                    machine.succeed(f"{statistics} -p 42")
                value = machine.succeed(statistics).strip()
                assert value == "42", value
                after = status()
                assert after == "statistics (binary='gnunet-service-statistics', status=started)", after
            finally:
                machine.succeed(f"{arm} -e")
                machine.wait_until_succeeds(f"test ! -e {private}/arm && test ! -e {private}/statistics")

    with subtest("Start the VM and connect to the guest console"):
        machine.start()
        architecture = machine.succeed("uname -m").strip()
        assert architecture == "${pkgs.stdenv.hostPlatform.parsed.cpu.name}", architecture
    with subtest("Verify the installed node and its private IPC"):
        first = check_ready()
    config = "runuser -u gnunet -- /run/current-system/sw/bin/gnunet-config"
    for option, directory in (("DATADIR", "share/gnunet"), ("LIBEXECDIR", "lib/gnunet/libexec")):
        discovered = machine.succeed(f'realpath -e "$({config} --section PATHS --option {option})"')
        assert discovered.strip() == f"${package}/{directory}", discovered
    included = machine.succeed(f"{config} --section peerstore --option USE_INCLUDED_HELLOS")
    assert included.strip() == "YES", included
    machine.succeed("grep -q '^gnunet://hello/' ${package}/share/gnunet/hellos/gnunet-bootstrap.hello")
    with subtest("Exercise user service activation and persistence"):
        check_user_arm()
    with subtest("Restart and stop the original node installation"):
        first_pid = check_stop()
        machine.succeed(f"systemctl start {unit}")
        assert check_ready() == first
        second_pid = check_stop()
        assert second_pid != first_pid
    lifecycle = [line for line in events() if line.startswith(("READY ", "STOPPED"))]
    assert lifecycle == [
        f"READY {first} tcp=none udp=none", "STOPPED",
        f"READY {first} tcp=none udp=none", "STOPPED",
    ]
  '';
}
