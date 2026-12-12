"""Replay retained private delegation observations without running GNUnet."""

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from gns_delegation_result import require_result
from reference.daemon_compare import gns_delegation_contract as case, gns_local_contract as local
from reference.daemon_compare.configuration import configuration_bytes
from reference.linux_image_mappings import STORE
from retained_linux_images import RetainedLinuxImages


PARENT_KEY = "000G0501040G2081040G2081040G2081040G2081040G2081040G208104"
PKEY = "000G0037FH3QTBCK15Y8BCCNRVWPV17ZC7TSGB1C9ZG2TPGHZVFV1GMG3W"
EDKEY = "000G05030C1G60R30C1G60R30C1G60R30C1G60R30C1G60R30C1G60R30C"


def retained(directory, name, data):
    (directory / name).write_bytes(data)
    return {"path": name, "sha256": hashlib.sha256(data).hexdigest()}


def delegation_fixture(output, rows):
    images = output / STORE
    images.mkdir()
    participants = {}
    for role in case.PARTICIPANTS:
        binary = role.encode("ascii")
        digest = hashlib.sha256(binary).hexdigest()
        (images / digest).write_bytes(binary)
        participants[role] = {"path": f"/build/{role}", "sha256": digest}

    def line(label, zone, kind, flags, value):
        return f"{label}.{zone}:\n  {kind} 3600000000 [{flags}] {value}\n".encode("ascii")

    for direction, row in rows.items():
        directory = output / direction
        directory.mkdir()
        client, service = local.DIRECTIONS[direction]
        runtime = Path("/tmp/gn-gns-delegation-fixture")
        sections = local.local_configuration_sections(runtime, c_service=service == "c",
                                                       rust_helper=participants["rust_helper"]["path"])
        configs = {name: retained(directory, file, configuration_bytes(sections[name]))
                   for name, file in local.CONFIGURATIONS.items()}
        actors = local.daemon_roles(direction)
        commands, shots = [], []
        checks = {name: dict(name=name, passed=True) for name in case.CHECKS}

        def observation(name, **observed):
            checks[name]["observation"] = observed

        def command(name, actor, *args, config="service", raw=b""):
            index = len(commands) + 1
            participant = participants[actor]
            argv = [participant["path"], "-c", str(directory / configs[config]["path"]), "-L", "ERROR", *args]
            daemon = name in actors
            entry = dict(name=name, argv=argv, pid=index + 100, configuration=configs[config],
                         one_shot=not daemon, diagnostic=False, owned_process_group=True, exit_code=0)
            for stream, data in (("stdout", raw), ("stderr", b"")):
                ref = retained(directory, f"{index:02d}-{name}.{stream}", data)
                entry.update({stream: ref["path"], stream + "_sha256": ref["sha256"]})
            commands.append(entry)
            if daemon:
                digest = participant["sha256"]
                artifact = {"path": f"{STORE}/{digest}", "sha256": digest}
                snapshot = dict(argv=argv.copy(), binary=artifact, loaded_files={}, mapped_files=[dict(
                    mapped_path=participant["path"], artifact=artifact, device=[0, 12], inode=index)])
                entry.update(stop_signal="SIGTERM", **dict.fromkeys(local.IMAGE_PHASES, snapshot))
                observation(name + "-owns-listener", pid=entry["pid"], uid=1000)
            else:
                entry["timed_out"] = False
                shots.append(name)
                checks[name + "-exit"] = dict(name=name + "-exit", passed=True)
            return entry["pid"]

        def cli(name, role, *args, raw=b""):
            command(name, f"{service}_{role}_cli", *args, raw=raw)

        def store(name, zone, label, kind, value):
            cli(name, "namestore", "-z", zone, "-a", "-n", label, "-t", kind, "-V", value, "-e", "1 h")

        def query(name, side, authority, label, kind, value, *, config):
            progress = b"|\rResolving... " if side == "c" else b""
            answer = (value + "\n").encode("ascii") if value else b""
            command(name, f"{side}_client", "--raw", "-T", "3 s", "-u", f"{label}.{authority}",
                    "-t", kind, config=config, raw=progress + answer)

        command("arm", actors["arm"], config="arm")
        command("client-arm", actors["client-arm"], config="client_arm")
        for _, name in local.SERVICE_ORDER:
            command(name, actors[name])
        cli("delegation-create-parent", "identity", "-C", "comparison-delegation")
        cli("delegation-read-parent", "identity", "-d", "-e", "comparison-delegation", "-q",
            raw=(PARENT_KEY + "\n").encode("ascii"))
        children = (("delegate-pkey", "PKEY", PKEY, "192.0.2.91", ("--ecdsa",)),
                    ("delegate-edkey", "EDKEY", EDKEY, "192.0.2.92", ()))
        for label, kind, key, address, flags in children:
            cli(label + "-create", "identity", "-C", label, *flags)
            cli(label + "-read-key", "identity", "-d", "-e", label, "-q", raw=(key + "\n").encode("ascii"))
            store(label + "-store-key", "comparison-delegation", label, kind, key)
            store(label + "-store-leaf", label, "leaf", "A", address)
        cli("delegation-list-parent", "namestore", "-z", "comparison-delegation", "-D", "-r", raw=b"".join(
            line(label, "comparison-delegation", kind, "rC", key) for label, kind, key, _, _ in reversed(children)))
        for label, _, _, address, _ in children:
            cli(label + "-list", "namestore", "-z", label, "-D", "-r", raw=line("leaf", label, "A", "r", address))
        command("zonemaster", actors["zonemaster"])
        pid = command("gns", actors["gns"])
        query("cache-delegate-pkey-1", service, "comparison-delegation", "delegate-pkey", "PKEY", "", config="service")
        for label, kind, key, address, _ in children:
            attempt = 2 if kind == "PKEY" else 1
            query(f"cache-{label}-{attempt}", service, "comparison-delegation", label, kind, key, config="service")
            query(label + "-cache-leaf-1", service, label, "leaf", "A", address, config="service")
        for label, kind, key, address, _ in children:
            query(label + "-key", client, PARENT_KEY, label, kind, key, config="client")
            query(label + "-answer", client, PARENT_KEY, "leaf." + label, "A", address, config="client")
            observation(label + "-key-original-gns-alive", pid=pid)
            observation(label + "-answer-original-gns-alive", pid=pid)
        observation("local-delegation-projection", labels=[child[0] for child in children])
        db = dict(path=str(local.namecache_database(runtime)), device=[0, 12], inode=20,
                  header=b"SQLite format 3\0".hex())
        observation("namecache-sqlite-storage", **db)
        observation("namecache-opens-sqlite", **db, owned_pid=next(cmd["pid"] for cmd in commands
                                                                  if cmd["name"] == "namecache"))
        row.update(status="passed", commands=commands, checks=list(checks.values()), owned_runtime_removed=True,
                   owned_uid=1000, runtime_root=str(runtime), configurations=configs, cleanup_errors=[],
                   linux_image_capture=dict(status="matched", matched=actors, unobserved_one_shot=shots))
    return {"participants": participants, "network": {"parent_netns": 142, "netns": 143}}


class GnsDelegationReplay(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name)
        self.rows = {direction: {} for direction in local.DIRECTIONS}
        self.report = delegation_fixture(self.output, self.rows)
        self.direction = "C-to-Rust"

    def check(self):
        images = RetainedLinuxImages(self.output)
        for direction, row in self.rows.items():
            require_result(self.output / direction, direction, row, self.report, images)

    def change_stdout(self, name, raw):
        row = next(row for row in self.rows[self.direction]["commands"] if row["name"] == name)
        ref = retained(self.output / self.direction, row["stdout"], raw)
        row["stdout_sha256"] = ref["sha256"]

    def test_replays_both_directions_with_one_initial_cache_miss(self):
        self.check()

    def test_requires_the_c_only_dht_get_actor(self):
        del self.report["participants"]["c_dht_get"]
        with self.assertRaisesRegex(ValueError, "wrong owned private GNS delegation runtime"):
            self.check()

    def test_rejects_a_leaf_from_the_other_family(self):
        self.change_stdout("delegate-edkey-answer", b"192.0.2.91\n")
        with self.assertRaisesRegex(ValueError, "exact private GNS delegation answer: delegate-edkey-answer"):
            self.check()

    def test_rejects_alias_between_the_parent_and_the_edkey_child(self):
        self.change_stdout("delegate-edkey-read-key", (PARENT_KEY + "\n").encode("ascii"))
        with self.assertRaisesRegex(ValueError, "must have distinct zones"):
            self.check()

    def test_rejects_a_child_key_from_the_wrong_family(self):
        self.change_stdout("delegate-pkey-read-key", (EDKEY + "\n").encode("ascii"))
        with self.assertRaisesRegex(ValueError, "wrong GNS zone key type: PKEY"):
            self.check()

    def test_rejects_a_noncritical_delegation(self):
        directory = self.output / self.direction
        parent_list = next(directory.glob("*-delegation-list-parent.stdout"))
        self.change_stdout("delegation-list-parent", parent_list.read_bytes().replace(b"[rC]", b"[r]", 1))
        with self.assertRaisesRegex(ValueError, "wrong private GNS listing"):
            self.check()

    def test_rejects_a_rebound_namecache_owner(self):
        checks = self.rows[self.direction]["checks"]
        witness = next(check for check in checks if check["name"] == "namecache-opens-sqlite")
        witness["observation"]["owned_pid"] = 42
        with self.assertRaisesRegex(ValueError, "not bound to the original SQLite owner"):
            self.check()
