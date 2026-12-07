"""Exercise both private GNS evidence directions and their original witnesses."""

from copy import deepcopy
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import gns_local_evidence as gns
from reference.daemon_compare import gns_local_contract as local
from reference.daemon_compare.configuration import configuration_bytes


class Capture:
    zone_key = "K" * 58
    runtime = PurePosixPath("/tmp/gn-gns-synthetic")
    uid = 1000
    util = "/stage/lib/libgnunetutil.so.0"
    sqlite = "/stage/lib/gnunet/libgnunet_plugin_namecache_sqlite.so"

    def __init__(self, root, direction):
        self.root = root
        self.direction = direction
        self.original = PurePosixPath("/original/comparison") / direction
        self.files = {}
        self.commands = {}
        self.checks = {name: {"name": name, "passed": True} for name in sorted(local.CHECKS)}
        self.roles = local.daemon_roles(direction)
        self.participants = {role: self.participant(role) for role in gns.C_TARGETS.keys() | local.RUST_TARGETS.keys()}
        self.staged = {path: {"path": f"/build/{PurePosixPath(path).name}", "sha256": gns.sha(path.encode())}
                       for path in (self.util, self.sqlite)}
        client, service = local.DIRECTIONS[direction]
        configs = local.local_configuration_sections(self.runtime, c_service=service == "c",
                                                     rust_helper=PurePosixPath(self.participants["rust_helper"]["path"]))
        self.configs = {role: self.retain(name, configuration_bytes(configs[role]))
                        for role, name in local.CONFIGURATIONS.items()}
        for name in ("arm", "client-arm", "statistics", "pils", "dht", "revocation", "identity", "namecache", "namestore"):
            self.daemon(name)
        self.shot("create-zone", service + "_identity_cli", ["-C", local.ZONE])
        self.shot("get-zone", service + "_identity_cli", ["-d", "-e", local.ZONE, "-q"], self.line(self.zone_key))
        transcript = []
        for label, kind, address in local.RECORDS:
            self.shot(f"publish-{kind.lower()}", service + "_namestore_cli",
                      ["-z", local.ZONE, "-a", "-n", label, "-t", kind, "-V", address, "-e", local.RECORD_LIFETIME])
            transcript.append(f"{label}.{local.ZONE}:\n  {kind} {local.RECORD_LIFETIME_US} [r] {address}\n")
        self.shot("list-private", service + "_namestore_cli", ["-z", local.ZONE, "-D", "-r"],
                  "".join(reversed(transcript)).encode("ascii"))
        for daemon in ("zonemaster", "gns"):
            self.daemon(daemon)
        for label, kind, address in local.RECORDS:
            query = ["--raw", "-T", "3 s", "-u", f"{label}.{local.ZONE}", "-t", kind]
            attempts = 2 if kind == "A" else 1
            for attempt in range(1, attempts + 1):
                self.shot(f"cache-{label}-{attempt}", service + "_client", query,
                          self.line(address) if attempt == attempts else b"")
        for label, kind, address in local.RECORDS:
            name = f"lookup-{kind.lower()}"
            self.shot(name, client + "_client", ["--raw", "-T", "3 s", "-u", f"{label}.{self.zone_key}", "-t", kind],
                      self.line(address), config="client")
            self.checks[name + "-original-gns-alive"]["observation"] = {"pid": self.commands["gns"]["pid"]}
        database = {"path": str(local.namecache_database(self.runtime)), "device": [0, 8], "inode": 94,
                    "header": b"SQLite format 3\0".hex()}
        self.checks["namecache-sqlite-storage"]["observation"] = database
        self.checks["namecache-opens-sqlite"]["observation"] = database | {"owned_pid": self.commands["namecache"]["pid"]}
        self.checks["local-cache-projection"]["observation"] = {"labels": [label for label, _, _ in local.RECORDS]}
        self.row = {"status": "passed", "cleanup_errors": [], "owned_runtime_removed": True,
                    "runtime_root": str(self.runtime), "owned_uid": self.uid, "commands": list(self.commands.values()),
                    "checks": list(self.checks.values()), "configurations": self.configs,
                    "linux_image_capture": {"status": "matched", "matched": self.roles,
                                            "unobserved_one_shot": [name for name in self.commands if name not in self.roles]}}
        self.report = {"schema": 1, "kind": local.RUN_KIND, "reference_profile": local.REFERENCE_PROFILE,
                       "status": "passed", "source_revision": "a" * 40, "network": {"parent_netns": 1, "netns": 2},
                       "participants": self.participants, "directions": {direction: self.row},
                       "reference_receipt_sha256": self.retain("reference-build.json", b"{}", global_file=True)["sha256"],
                       "rust_build": {role: self.retain(f"{program}.cargo.jsonl", role.encode(), global_file=True)
                                      for role, (_, program, _) in local.RUST_LOG_TARGETS.items()}}
        if direction == "C-to-Rust":
            self.report["statistics_watch_build"] = self.retain(local.STATISTICS_WATCH_BUILD, b"{}", global_file=True)

    @staticmethod
    def line(value):
        return (value + "\n").encode("ascii")

    @staticmethod
    def participant(role):
        path = f"/actors/{role}"
        return {"path": path, "sha256": gns.sha(path.encode())}

    def retain(self, name, data, *, global_file=False):
        relative = Path("comparison") / ("" if global_file else self.direction) / name
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digest = gns.sha(data)
        self.files[relative.as_posix()] = digest
        return {"path": name, "sha256": digest}

    def command(self, name, actor, config, args, *, one_shot, stdout):
        number = len(self.commands) + 1
        if actor == "c_client":
            stdout = b"|\rResolving... " + stdout
        row = {"name": name, "pid": 400 + number, "configuration": self.configs[config],
               "argv": [self.participants[actor]["path"], "-c", str(self.original / self.configs[config]["path"]),
                        "-L", "ERROR", *args],
               "owned_process_group": True, "diagnostic": False, "one_shot": one_shot, "exit_code": 0}
        for channel, data in (("stdout", stdout), ("stderr", b"")):
            ref = self.retain(f"{number:02d}-{name}.{channel}", data)
            row.update({channel: ref["path"], channel + "_sha256": ref["sha256"]})
        self.commands[name] = row
        exit_check = name + ("-exit" if one_shot else "-graceful-exit")
        self.checks.setdefault(exit_check, {"name": exit_check, "passed": True})["observation"] = {"actual": 0, "expected": 0}
        return row

    def daemon(self, name):
        actor = self.roles[name]
        config = {"arm": "arm", "client-arm": "client_arm"}.get(name, "service")
        row = self.command(name, actor, config, [], one_shot=False, stdout=b"")
        row["stop_signal"] = "SIGTERM"
        self.checks[name + "-owns-listener"]["observation"] = {"pid": row["pid"], "uid": self.uid}
        images = [self.participants[actor]["path"]]
        if actor.startswith("c_"):
            images.append(self.util)
        if actor == "c_namecache":
            images.append(self.sqlite)
        maps = []
        for inode, original in enumerate(images, 1):
            data = original.encode()
            ref = self.retain("runtime-images/" + gns.sha(data), data, global_file=True)
            maps.append({"device": [0, 8], "inode": inode, "mapped_path": original, "artifact": ref})
        live = {"argv": row["argv"][:], "binary": maps[0]["artifact"], "mapped_files": maps,
                "loaded_files": {item["artifact"]["path"]: item["artifact"]["sha256"] for item in maps[1:]}}
        row.update({phase: deepcopy(live) for phase in local.IMAGE_PHASES})

    def shot(self, name, actor, args, stdout=b"", *, config="service"):
        self.command(name, actor, config, args, one_shot=True, stdout=stdout)["timed_out"] = False

    def replace_stdout(self, name, data):
        row = self.commands[name]
        row["stdout_sha256"] = self.retain(row["stdout"], data)["sha256"]

    def artifacts(self):
        return gns.Artifacts(self.root, {"observation": {"path": "comparison/result.json"},
                                        "artifacts": [{"path": path, "sha256": digest} for path, digest in self.files.items()]})

    def verify(self):
        row = gns.run_row(self.report, self.direction)
        return gns.require_runtime(self.artifacts(), self.report, row, self.direction, self.staged)


class GnsLocalEvidenceTests(TestCase):
    def capture(self, direction):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Capture(Path(temporary.name), direction)

    def test_both_directions_bind_original_daemons_and_sqlite(self):
        for direction, client, daemon, sqlite in (("C-to-Rust", "c_client", "rust_service", False),
                                                  ("Rust-to-C", "rust_client", "c_service", True)):
            with self.subTest(direction=direction):
                case = self.capture(direction)
                processes, libraries, actors = case.verify()
                self.assertEqual([row["role"] for row in processes], list(case.roles))
                self.assertIn(client, actors)
                self.assertEqual(processes[-1]["argv"][0], case.participants[daemon]["path"])
                self.assertIn(case.staged[case.util], libraries)
                self.assertEqual(case.staged[case.sqlite] in libraries, sqlite)
                artifacts = case.artifacts()
                self.assertEqual(gns.retained_records(artifacts, case.report, case.row, direction), artifacts.by_path)

    def test_rejects_wrong_address_and_changed_record_flags(self):
        for direction, command, data, message in (
            ("C-to-Rust", "lookup-aaaa", b"2001:db8::62\n", "wrong original GNS answer: lookup-aaaa"),
            ("Rust-to-C", "list-private", None, "did not list exactly the two original private records"),
        ):
            with self.subTest(direction=direction, command=command):
                case = self.capture(direction)
                if data is None:
                    log = case.commands[command]["stdout"]
                    data = (case.root / "comparison" / direction / log).read_bytes().replace(b"[r]", b"[pr]", 1)
                case.replace_stdout(command, data)
                with self.assertRaisesRegex(ValueError, message):
                    case.verify()

    def test_rejects_crossed_lookup_actors_and_configurations(self):
        for field in ("actor", "configuration"):
            with self.subTest(field=field):
                case = self.capture("C-to-Rust")
                query = case.commands["lookup-a"]
                if field == "actor":
                    query["argv"][0] = case.participants["rust_client"]["path"]
                else:
                    query["argv"][2] = str(case.original / case.configs["service"]["path"])
                    query["configuration"] = case.configs["service"]
                with self.assertRaisesRegex(ValueError, "wrong original GNS process, arguments or exit: lookup-a"):
                    case.verify()

    def test_rejects_missing_original_mapping_and_sqlite_plugin(self):
        case = self.capture("Rust-to-C")
        gns_file = case.commands["gns"][local.IMAGE_PHASES[0]]["binary"]["path"]
        removed = case.files.pop("comparison/" + gns_file)
        with self.assertRaisesRegex(ValueError, "original mapped file missing from raw artifacts"):
            case.verify()
        case.files["comparison/" + gns_file] = removed
        for phase in local.IMAGE_PHASES:
            image = case.commands["namecache"][phase]
            plugin = image["mapped_files"].pop()["artifact"]
            del image["loaded_files"][plugin["path"]]
        with self.assertRaisesRegex(ValueError, "lacked required original C libraries: c_namecache"):
            case.verify()

    def test_rejects_sqlite_descriptor_for_different_inode_and_restarted_resolver(self):
        for check, field, message in (
            ("namecache-opens-sqlite", "inode", "SQLite header or file descriptor"),
            ("lookup-aaaa-original-gns-alive", "pid", "did not retain the original resolver"),
        ):
            with self.subTest(check=check):
                case = self.capture("Rust-to-C")
                case.checks[check]["observation"][field] += 1
                with self.assertRaisesRegex(ValueError, message):
                    case.verify()

    def test_rejects_participant_aliases(self):
        case = self.capture("Rust-to-C")
        case.participants["c_client"] = case.participants["rust_client"].copy()
        with self.assertRaisesRegex(ValueError, "wrong original private GNS comparison"):
            case.verify()
