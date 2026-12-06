"""Exercise the retained NAT comparison gate without native processes."""

import copy
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import tempfile
import unittest

import nat_result
from reference.daemon_compare import nat_contract as nat


def retain(output, name, raw):
    (output / name).write_bytes(raw)
    return {"path": name, "sha256": sha256(raw).hexdigest()}


def nat_fixture(output, directions, origin, *, profile=nat.PROFILE):
    fixture = nat.FIXTURES[profile]
    build_kind = nat_result.BUILD_ORIGINS[origin]
    upstream = ({"revision": nat_result.REVISION, "tag": nat_result.TAG,
                 "tracked_sources_clean": True, "tracked_input_sha256": "1" * 64} if origin == "pinned" else
                nat_result.published_target().identity() | {"source_tree_sha256": "2" * 64})
    build, prefix = PurePosixPath("/original/build"), PurePosixPath("/original/prefix")
    original_work, original_run = PurePosixPath("/original/workspace"), PurePosixPath("/original/evidence")
    (output / "runtime-images").mkdir()

    def image(payload):
        digest = sha256(payload).hexdigest()
        return retain(output, "runtime-images/" + digest, payload)

    participants, refs, c_artifacts, rust_build = {}, {}, {}, {}

    def actor(role, path):
        refs[role] = image(role.encode())
        participants[role] = {"path": str(path), "sha256": refs[role]["sha256"]}

    for role, target in nat_result.OPTIONAL_ACTORS[nat.PROFILE].executables.items():
        built = build / target.build_path
        actor("c_" + role, prefix / target.install_dir / built.name)
        c_artifacts[role] = participants["c_" + role] | {"built_path": str(built)}
    for role, (kind, name, manifest) in nat.RUST_TARGETS.items():
        actor(role, original_work / "target" / "debug" / name)
        source = (original_work / manifest).parent / "src/main.rs"
        artifact = {"reason": "compiler-artifact", "target": {"name": name, "kind": [kind], "src_path": str(source)},
                    "profile": {"test": False}, "manifest_path": str(original_work / manifest),
                    "executable": participants[role]["path"]}
        messages = json.dumps(artifact) + '\n{"reason":"build-finished","success":true}\n'
        rust_build[role] = retain(output, f"{name}.cargo.jsonl", messages.encode())

    util = image(b"libgnunetutil")
    util_path = str(prefix / "lib" / "libgnunetutil.so.1")
    manifest = {"status": "passed", "kind": build_kind, "upstream": upstream, "source_unchanged": True,
                "build": str(build), "prefix": str(prefix), "nat": {"artifacts": c_artifacts, "libraries": []},
                "libraries": [{"path": util_path, "sha256": util["sha256"]}]}
    receipt = retain(output, "reference-build.json", json.dumps(manifest).encode())

    for direction, (client, service) in nat.DIRECTIONS.items():
        row = directions[direction]
        case_dir = nat.case_directory(direction, profile=profile)
        folder = output / case_dir
        folder.mkdir()
        runtime = PurePosixPath("/tmp") / (nat.RUNTIME_PREFIX + direction)
        cfg = retain(folder, nat.CONFIG, fixture.configuration(runtime).encode())
        checks = {name: {"name": name, "passed": True} for name in nat.CHECK_SEQUENCE}
        commands = []
        for index, name in enumerate(nat.COMMANDS, start=1):
            role = service if name in nat.SERVICES else client
            path = participants[role]["path"]
            one_shot = name == nat.IDLE
            argv = [path, *fixture.options(name, original_run / case_dir / nat.CONFIG)]
            command = {"name": name, "argv": argv, "pid": 100 + index, "configuration": cfg,
                       "exit_code": 0, "one_shot": one_shot, "diagnostic": False, "owned_process_group": True}
            commands.append(command)
            exit_check = name + ("-exit" if one_shot else "-graceful-exit")
            checks[exit_check]["observation"] = {"expected": 0, "actual": 0}
            for channel in ("stdout", "stderr"):
                raw = fixture.transcript().replace(b"\n", b"\r\n") if name == nat.MONITOR and channel == "stdout" else b""
                ref = retain(folder, f"{index:02d}-{name}.{channel}", raw)
                command.update({channel: ref["path"], channel + "_sha256": ref["sha256"]})
            if name in nat.SERVICES:
                checks[name + "-owns-listener"]["observation"] = {"pid": command["pid"], "uid": 99}
            if one_shot:
                command["timed_out"] = False
                continue
            command["stop_signal"] = "SIGTERM"
            mapping = {"inode": index, "device": [0, 2], "artifact": refs[role], "mapped_path": path}
            snapshot = {"argv": argv, "binary": refs[role], "mapped_files": [mapping], "loaded_files": {}}
            if role.startswith("c_"):
                snapshot["mapped_files"].append({"inode": 44, "device": [0, 2], "artifact": util,
                                                 "mapped_path": util_path})
                snapshot["loaded_files"][util["path"]] = util["sha256"]
            command.update({phase: copy.deepcopy(snapshot) for phase in nat.CHECKPOINTS})
        for name, line in fixture.callbacks().items():
            checks[name]["observation"] = {"expected": line, "actual_line": line + "\r"}
        row.update(actors={"client": client, "service": service}, checks=list(checks.values()),
                   commands=commands, configuration=cfg, cleanup_errors=[], owned_runtime=str(runtime), owned_uid=99)
    return {"reference_receipt_sha256": receipt["sha256"], "upstream": upstream, "participants": participants,
            "run_directory": str(original_run), "workspace": str(original_work), "source_revision": "4" * 40,
            "rust_build": rust_build, **nat.profile_fields(profile)}


class NatCandidate(unittest.TestCase):
    def fixture(self, output, origin, *, profile=nat.PROFILE):
        directions = {direction: {"status": "passed"} for direction in nat.DIRECTIONS}
        return {"schema": 1, "kind": nat.RUN_KIND, "reference_profile": nat.PROFILE,
                "reference_build_kind": nat_result.BUILD_ORIGINS[origin], "status": "passed", "directions": directions,
                **nat_fixture(output, directions, origin, profile=profile)}

    def test_each_family_and_origin_can_be_verified_after_relocation(self):
        for origin in nat_result.BUILD_ORIGINS:
            for profile in nat.FIXTURES:
                with self.subTest(origin=origin, profile=profile), tempfile.TemporaryDirectory() as directory:
                    output = Path(directory)
                    report = self.fixture(output, origin, profile=profile)
                    self.assertNotEqual(str(output), report["run_directory"])
                    nat_result.verify(output, report, origin, profile=profile)
                    with self.assertRaisesRegex(ValueError, "two-direction comparison"):
                        nat_result.verify(output, report, "published" if origin == "pinned" else "pinned", profile=profile)

    def test_ipv4_evidence_cannot_be_relabelled_as_ipv6(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            report = self.fixture(output, "pinned")
            with self.assertRaisesRegex(ValueError, "wrong NAT comparison profile"):
                nat_result.verify(output, report, "pinned", profile=nat.IPV6_PROFILE)
            report.update(nat.profile_fields(nat.IPV6_PROFILE))
            for direction in nat.DIRECTIONS:
                (output / direction).rename(output / nat.case_directory(direction, profile=nat.IPV6_PROFILE))
            with self.assertRaisesRegex(ValueError, "wrong retained configuration"):
                nat_result.verify(output, report, "pinned", profile=nat.IPV6_PROFILE)

    def test_ipv6_replay_requires_the_listener_option_and_monitor_address(self):
        for mutation, diagnostic in (("configuration", "wrong retained configuration"),
                                     ("monitor", "wrong command for nat-client")):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                report = self.fixture(output, "pinned", profile=nat.IPV6_PROFILE)
                direction = "C-to-Rust"
                row = report["directions"][direction]
                folder = output / nat.case_directory(direction, profile=nat.IPV6_PROFILE)
                if mutation == "configuration":
                    config = (folder / nat.CONFIG).read_bytes().replace(b"DISABLEV6 = YES\n", b"")
                    row["configuration"] = retain(folder, nat.CONFIG, config)
                else:
                    argv = next(command["argv"] for command in row["commands"] if command["name"] == nat.MONITOR)
                    argv[argv.index("--in") + 1] = "127.0.0.1:2086"
                with self.assertRaisesRegex(ValueError, diagnostic):
                    nat_result.verify(output, report, "pinned", profile=nat.IPV6_PROFILE)

    def test_cannot_substitute_callback_log_actor_image_or_shutdown(self):
        for mutation, diagnostic in (
            ("transcript", "incorrect callback transcript"),
            ("source", "wrong pinned C source"),
            ("image", "invalid retained Linux process image"),
            ("one-shot", "one-shot caller claims live images"),
            ("cleanup", "unclean or wrong command"),
            ("direction", "wrong direction"),
            ("chronology", "reordered or failed observations"),
        ):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                report = self.fixture(output, "pinned")
                row = report["directions"]["C-to-Rust"]
                idle, first, monitor, _ = row["commands"]
                if mutation == "transcript":
                    log = retain(output / "C-to-Rust", monitor["stdout"], b"+ wrong registration\n")
                    monitor["stdout_sha256"] = log["sha256"]
                elif mutation == "source":
                    report["upstream"]["revision"] = "5" * 40
                    manifest = json.loads((output / "reference-build.json").read_bytes())
                    manifest["upstream"] = report["upstream"]
                    report["reference_receipt_sha256"] = retain(output, "reference-build.json",
                                                              json.dumps(manifest).encode())["sha256"]
                elif mutation == "image":
                    (output / first["ready_images"]["binary"]["path"]).write_bytes(b"other binary")
                elif mutation == "one-shot":
                    idle["ready_images"] = monitor["ready_images"]
                elif mutation == "cleanup":
                    first["forced_kill"] = True
                elif mutation == "chronology":
                    checks = row["checks"]
                    checks[8], checks[9] = checks[9], checks[8]
                else:
                    row["actors"]["client"] = "rust_client"
                with self.assertRaisesRegex(ValueError, diagnostic):
                    nat_result.verify(output, report, "pinned")


if __name__ == "__main__":
    unittest.main()
