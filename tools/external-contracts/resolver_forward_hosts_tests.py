"""Exercise the offline Resolver validator with disposable synthetic records."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release as gate
import resolver_forward_hosts as adapter
import resolver_forward_hosts_receipt as producer
from reviewed_slot import ReviewedSlot
from resolver_ptr_contract_tests import IPV4, IPV6, fixture as ptr_fixture
from resolver_reverse_ptr_evidence import PTR_CAPTURE, RESOLV, RESOLV_FILE, RESOLV_INPUT


class Control:
    def __init__(self, root, profile, capture=adapter.HOSTS_CAPTURE):
        self.root = root
        self.profile = profile
        self.capture = capture
        self.base = f"comparison/{profile.direction}/{capture.name}"
        self.run = {"schema": 1, "kind": adapter.RUN_KIND, "status": "passed", "reference_profile": "resolver",
                    "source_revision": "1" * 40, "participants": {}, "captured_profiles": [capture.name],
                    "private_network": {"before": {"parent_netns": 3, "netns": 4}, "after": {"parent_netns": 3, "netns": 4}},
                    "directions": {profile.direction: {"status": "passed"}}}
        self.case = {"status": "passed", "cleanup_errors": [], "checks": [], "commands": [], "queries": []}
        self.run["directions"][profile.direction]["profiles"] = {capture.name: self.case}
        self.receipt = {"schema": 1, "reference_revision": adapter.REVISION, "requirement": profile.case,
                        "profile": capture.profile, "direction": profile.direction, "adapter": capture.adapter,
                        "build": {"profile": capture.profile, "binaries": [], "inputs": []},
                        "implementation_inputs": {}, "artifacts": [], "processes": []}
        fixture = self.write("comparison/hosts-fixture", adapter.HOSTS, raw=True)
        self.run["hosts"] = {"path": "/etc/hosts", "sha256": fixture["sha256"], "artifact": fixture | {"path": "hosts-fixture"}}
        self.receipt["implementation_inputs"][adapter.FIXTURE_INPUT] = fixture["sha256"]
        if capture == PTR_CAPTURE:
            resolv = self.write(f"comparison/{RESOLV_FILE}", RESOLV, raw=True)
            self.run["resolv"] = {"path": "/etc/resolv.conf", "sha256": resolv["sha256"],
                                  "artifact": resolv | {"path": RESOLV_FILE}}
            self.run["private_dns"] = self.run["private_network"]["before"] | {"nameserver": "127.0.0.1"}
            self.receipt["implementation_inputs"][RESOLV_INPUT] = resolv["sha256"]
        self.build_records()
        self.case_records()

    def write(self, name, data, *, raw=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        row = {"path": name, "sha256": adapter.sha(data)}
        if raw:
            artifacts = self.receipt["artifacts"]
            artifacts[:] = [ref for ref in artifacts if ref["path"] != name] + [row]
        return row

    def original(self, name, data, category="inputs"):
        ref = self.write(name, data)
        self.receipt["build"][category].append(ref)
        return ref | {"path": str(self.root / name)}

    def build_records(self):
        build, inputs = self.receipt["build"], self.receipt["implementation_inputs"]
        participants, profile = self.run["participants"], self.profile
        host = {"system": "Linux", "machine": "x86_64"}
        triple = "x86_64-unknown-linux-gnu"
        upstream = {"tag": "v0.29.1", "revision": adapter.REVISION, "tracked_sources_clean": True}
        build_dir, c_prefix, source = (str(self.root / path) for path in ("c/build", "prefix", "official"))
        c_artifacts, binaries = {}, {}
        for role, program, install, directory in (
                ("client", "gnunet-resolver", "bin", "src/cli/util"),
                ("service", "gnunet-service-resolver", "lib/gnunet/libexec", "src/service/util")):
            binaries["c_" + role] = content = b"\x7fELF" + ("official " + program).encode()
            selected = self.original(f"prefix/{install}/{program}", content, "binaries")
            participants["c_" + role] = selected
            original = self.original(f"c/build/{directory}/{program}", content, "binaries")
            c_artifacts[role] = selected | {"built_path": original["path"]}
        binaries["rust_client"] = b"\x7fELFnative client"
        binaries["rust_service"] = b"\x7fELFnative service"
        participants[profile.rust_actor] = self.original(
            f"rust/target/debug/{profile.program}", binaries[profile.rust_actor], "binaries",
        )
        self.binaries = binaries
        self.library_content = b"official library"
        self.library = self.original("prefix/lib/libgnunetutil.so.0.0", self.library_content)

        def command(name, argv):
            row = self.original(f"c/{name}.log", name.encode())
            return {"name": name, "argv": argv, "exit_code": 0, "log": row["path"], "log_sha256": row["sha256"]}

        header = self.original("c/build/gnunet_private_config.h", b'#define PACKAGE_VERSION "0.29.1"\n')
        default = self.original("c/build/src/service/util/resolver.conf", b"[resolver]\n")
        inputs.update({"tools/reference/build_reference.py": "2" * 64, "spec/gnunet/compatibility-policy.json": "3" * 64})
        c = {"schema": 1, "kind": "unmodified-official-c-reference-build", "status": "passed", "host": host,
             "source_unchanged": True, "upstream": upstream, "source": source, "build": build_dir, "prefix": c_prefix,
             "builder_sha256": inputs["tools/reference/build_reference.py"],
             "reference_policy_sha256": inputs["spec/gnunet/compatibility-policy.json"],
             "commands": [command("meson-setup", ["meson", "setup", build_dir, source, "--prefix=" + c_prefix]),
                          command("meson-build", ["meson", "compile", "-C", build_dir, "gnunet-resolver", "gnunet-service-resolver"])],
             "tool_versions": [command("meson-version", ["meson", "--version"]), command("compiler-version", ["cc", "--version"])],
             "generated_config": header, "libraries": [self.library],
             "resolver": {"artifacts": c_artifacts, "generated_configurations": [default]}}
        c_ref = self.write("comparison/reference-build.json", self.encoded(c), raw=True)
        self.run.update(upstream=upstream, reference_build_kind=c["kind"], reference_receipt_sha256=c_ref["sha256"])

        program, package = profile.program, profile.package
        owner = f"apps/{program}"
        lock = self.write("workspace/Cargo.lock", b"lock")
        inputs.update({"Cargo.lock": lock["sha256"], f"{owner}/Cargo.toml": "4" * 64, f"{owner}/src/main.rs": "5" * 64})
        compiler = self.original("rust/rustc.txt", f"host: {triple}\nversion: 1.1\nrelease: 1.1\ncommit-hash: xxx\n".encode())
        build["toolchain"] = {"host": host, "rustc": compiler | {"path": "rust/rustc.txt"}}
        args = ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", package, "--bin", program,
                "--target-dir", str(self.root / "rust" / "target"), "--message-format=json"]
        build["argv"] = args
        binary = participants[profile.rust_actor]
        manifest = self.root / "workspace" / owner
        self.events = [{"reason": "compiler-artifact", "manifest_path": str(manifest / "Cargo.toml"),
                        "target": {"src_path": str(manifest / "src/main.rs"), "name": program, "kind": ["bin"]},
                        "fresh": False, "profile": {"test": False}, "executable": binary["path"]},
                       {"reason": "build-finished", "success": True}]
        self.rust = {"kind": adapter.BUILD_KIND, "schema": adapter.BUILD_SCHEMA, "exit_code": 0, "host": host, "binary": binary,
                     "source_inputs": inputs, "source_revision": self.run["source_revision"], "argv": args,
                     "compiler": compiler, "cargo_stderr": self.original("rust/cargo.stderr", b""),
                     "lockfile": lock | {"path": str(self.root / "workspace/Cargo.lock")}}
        self.freeze_build()

    def freeze_build(self):
        build = self.receipt["build"]
        build["inputs"][:] = [item for item in build["inputs"] if item["path"] != "rust/cargo.jsonl"]
        self.rust["cargo_log"] = self.original(f"rust/{self.profile.direction}/cargo.jsonl",
                                               b"".join(self.encoded(event) for event in self.events))
        build["receipt"] = self.write(f"rust/{self.profile.direction}/build-result.json", self.encoded(self.rust))

    @staticmethod
    def encoded(value):
        return json.dumps(value).encode() + b"\n"

    def case_artifact(self, name, data):
        return self.write(f"{self.base}/{name}", data, raw=True) | {"path": name}

    def check(self, name, observation=None):
        row = {"name": name, "passed": True}
        if observation is not None:
            row["observation"] = observation
        self.case["checks"].append(row)

    def case_records(self):
        runtime = "/tmp/gn-resolver-control"
        endpoint = runtime + "/resolver.sock"
        configuration = self.case_artifact("resolver.conf", (
            f"[PATHS]\nGNUNET_HOME = {runtime}\nGNUNET_RUNTIME_DIR = {runtime}\n"
            f"[resolver]\nUNIXPATH = {endpoint}\nPORT = 0\nHOSTNAME = 127.0.0.1\nBINDTO = 127.0.0.1\n"
            "START_ON_DEMAND = NO\nUNIX_MATCH_UID = YES\nUNIX_MATCH_GID = NO\n").encode())
        self.case["configuration"] = configuration
        self.check("resolver-service-owns-listener", {"pid": 8, "uid": 1000})
        self.check("resolver-service-graceful-exit", {"actual": 0, "expected": 0})
        for name in ("hosts-input-unchanged-before-start", "hosts-input-unchanged-before-query", "hosts-input-unchanged-after-stop",
                     "resolver-service-listening", "resolver-service-stopped-on-request", "socket-removed", "configuration-unchanged",
                     "resolver-service-matching-ready-and-pre-stop-images"):
            self.check(name)
        dns_count = 2 if self.capture == PTR_CAPTURE else 0
        expected = {"requests": 2, "udp_sends": dns_count, "dns_results": dns_count}
        peers = {"pid": 8, "uid": 1000, "gid": 1000}
        for index, (role, actor) in enumerate(zip(self.capture.roles, self.profile.participants)):
            participant = self.run["participants"][actor]
            binary = self.case_artifact("runtime-images/" + participant["sha256"], self.binaries[actor])
            maps = [{"device": [1, 2], "inode": 121, "mapped_path": participant["path"], "artifact": binary}]
            loaded = {}
            if actor.startswith("c_"):
                library = self.case_artifact("runtime-images/" + self.library["sha256"], self.library_content)
                maps.append({"device": [1, 2], "inode": 122, "mapped_path": self.library["path"], "artifact": library})
                loaded[library["path"]] = library["sha256"]
            epoch = {"binary": binary, "loaded_files": loaded, "mapped_files": maps}
            argv = [participant["path"], "-c", str(self.root / self.base / "resolver.conf"), "-L", "ERROR"]
            pid = 8 + index
            command = {"name": role, "pid": pid, "argv": argv, "one_shot": index > 0, "diagnostic": False,
                       "owned_process_group": True, "exit_code": 0, "configuration": configuration}
            stdout = b""
            if index:
                if self.capture == PTR_CAPTURE:
                    name, query, checks = ptr_fixture((IPV4, IPV6)[index - 1])
                    assert name == role
                    stdout = (query["expected_name"] + "\n").encode("ascii")
                    for key, check in checks.items():
                        self.check(key, check.get("observation"))
                else:
                    alias, address = adapter.QUERIES[index - 1]
                    query = {"alias": alias, "address": address}
                    stdout = (address + "\n").encode("ascii")
                    self.check(role + "-answer", {"alias": alias, "expected": address})
                argv.extend(self.capture.client_args(query))
                self.case["queries"].append(query | {"command": role,
                    "original_connection": {"client_pid": pid, "socket": {"fd": 4, "inode": 22 + index, "path": endpoint, "peer": dict(peers)},
                                            "images_before": epoch, "images_after": copy.deepcopy(epoch)}})
                self.check(role + "-exit", {"actual": 0, "expected": 0})
            else:
                command.update(stop_signal="SIGTERM", ready_images=epoch, pre_stop_images=copy.deepcopy(epoch))
                if actor == "rust_service":
                    counters = ", ".join(f"{key}: {count}" for key, count in expected.items())
                    stdout = f"READY resolver\nSTOPPED Report {{ {counters} }}\n".encode("ascii")
                    self.check("rust-service-handled-ipc-requests", expected)
                    self.check("rust-service-sent-and-processed-dns" if dns_count else "hosts-required-no-upstream-dns", expected)
            for channel, content in (("stdout", stdout), ("stderr", b"")):
                reference = self.case_artifact(f"{index + 1:02d}-{role}.{channel}", content)
                command[channel] = reference["path"]
                command[channel + "_sha256"] = reference["sha256"]
            self.case["commands"].append(command)
            self.receipt["processes"].append({"role": role, "argv": list(argv), "exit_code": 0, "termination": "exited",
                "binary": binary | {"path": f"{self.base}/{binary['path']}"}, "binary_before": binary["sha256"],
                "binary_after": binary["sha256"], "loaded_files_before": {f"{self.base}/{key}": value for key, value in loaded.items()},
                "loaded_files_after": {f"{self.base}/{key}": value for key, value in loaded.items()}})

    def verify(self):
        self.receipt["observation"] = self.write("comparison/result.json", self.encoded(self.run))
        adapter.verify_capture(self.root, self.receipt, self.capture)


class ResolverForwardHostsTests(unittest.TestCase):
    def test_both_normal_direction_shapes(self):
        for profile in adapter.PROFILES.values():
            with self.subTest(direction=profile.direction), tempfile.TemporaryDirectory() as root:
                Control(Path(root).resolve(), profile).verify()

    def test_single_direction_exports_and_passes_the_pinned_gate_adapter(self):
        for capture in producer.CAPTURES.values():
            self.verify_exports(capture)

    def test_local_receipt_defers_semantics_to_the_pinned_gate_adapter(self):
        capture, direction = adapter.HOSTS_CAPTURE, adapter.FORWARD.direction
        slots = producer.reviewed_slots(capture=capture)
        slot = slots[direction]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            control = Control(root, capture.directions[direction], capture)
            control.verify()
            run = root / control.receipt["observation"]["path"]
            inputs = control.receipt["implementation_inputs"]
            with (patch.object(gate, "local_result_enabled", return_value=True),
                  patch.object(producer, "reviewed_slots", return_value=slots),
                  patch.object(ReviewedSlot, "implementation_inputs", return_value=inputs),
                  patch.object(adapter, "verify_capture") as replay):
                receipt = producer.assemble(root, root / "official", root / "local.json", root / "rust", [run], capture)
            replay.assert_not_called()
            case = dict(slot.case, profile_direction_review="reviewed")
            result = gate.verify_receipt(receipt.read_bytes(), receipt, {case["id"]: case},
                                         {capture.profile: slot.profile}, lambda _profile: inputs,
                                         gate.canonical_digest(slot.reference_inputs), root, {capture.adapter: slot.adapter})
            self.assertEqual(result, (case["id"], capture.profile, direction, None))

    def verify_exports(self, capture):
        slots = producer.reviewed_slots(capture=capture)
        for direction, slot in slots.items():
            with self.subTest(capture=capture.name, direction=direction), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                control = Control(root, capture.directions[direction], capture)
                control.verify()
                run_file = root / control.receipt["observation"]["path"]
                inputs = control.receipt["implementation_inputs"]
                exported = root / "export"
                with (patch.object(producer, "reviewed_slots", return_value=slots),
                      patch.object(ReviewedSlot, "implementation_inputs", return_value=inputs),
                      patch.object(gate, "tracked_inputs", return_value=slot.reference_inputs)):
                    index = json.loads(producer.assemble(root, root / "official", exported, root / "rust",
                                                         [run_file], capture).read_bytes())
                self.assertEqual(len(index["records"]), 1)
                retained = exported / index["records"][0]["path"]
                case = dict(slot.case, profile_direction_review="reviewed")
                result = gate.verify_receipt(retained.read_bytes(), retained, {case["id"]: case},
                                             {capture.profile: slot.profile}, lambda _profile: inputs,
                                             gate.canonical_digest(slot.reference_inputs), exported,
                                             {capture.adapter: slot.adapter})
                expected_slot = {"profile": capture.profile, "direction": direction, "adapter": capture.adapter}
                self.assertEqual(result, gate.slot_key(case, expected_slot))

    def test_capture_cannot_award_the_uncaptured_direction(self):
        with tempfile.TemporaryDirectory() as temporary:
            control = Control(Path(temporary).resolve(), adapter.FORWARD)
            control.verify()
            other = control.receipt | {"direction": adapter.REVERSE.direction, "requirement": adapter.REVERSE.case}
            with self.assertRaisesRegex(ValueError, "receipt direction was not captured"):
                adapter.verify(control.root, other)

    def test_replaced_process_socket_lifecycle_and_original_stdout_are_rejected(self):
        def wrong_stdout(bundle):
            command = bundle.case["commands"][1]
            command["stdout_sha256"] = bundle.case_artifact(command["stdout"], b"127.0.0.2\n")["sha256"]

        def wrong_client_image(bundle):
            bundle.case["queries"][0]["original_connection"]["images_after"]["mapped_files"][0]["inode"] += 1

        def wrong_target(bundle):
            bundle.events[0]["target"]["kind"] = ["example"]
            bundle.freeze_build()

        mutations = (
            (lambda b: b.run["private_network"]["after"].update(netns=3), "stable private loopback network"),
            (lambda b: b.case["queries"][0]["original_connection"]["socket"]["peer"].update(pid=21), "original client socket"),
            (lambda b: b.case["queries"][0].update(command="lookup-ipv6"), "normal Resolver command"),
            (lambda b: b.case["commands"][0].update(stop_signal="SIGKILL"), "unclean Resolver actor"),
            (lambda b: b.receipt["processes"][0].update(loaded_files_after={"invented": "bad"}), "receipt process"),
            (wrong_client_image, "mappings changed"),
            (wrong_stdout, "client output"),
            (wrong_target, "wrong original Cargo target"),
        )
        for change, error in mutations:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as root:
                bundle = Control(Path(root).resolve(), adapter.REVERSE)
                change(bundle)
                with self.assertRaisesRegex(ValueError, error):
                    bundle.verify()

    def test_hosts_fixture_must_be_original_pinned_bytes(self):
        fixture = Path(__file__).resolve().parents[2] / adapter.FIXTURE_INPUT
        self.assertEqual(fixture.read_bytes(), adapter.HOSTS)
        with tempfile.TemporaryDirectory() as root:
            bundle = Control(Path(root).resolve(), adapter.FORWARD)
            (bundle.root / "comparison/hosts-fixture").write_bytes(b"127.0.0.1 localhost\n")
            with self.assertRaisesRegex(ValueError, "wrong evidence artifact hash"):
                bundle.verify()

    def test_ptr_requires_its_own_capture_nameserver_exchange_and_client_output(self):
        for change, error in (
            (lambda b: b.run.update(captured_profiles=[adapter.RUN_PROFILE]), "selected Resolver profile was not captured"),
            (lambda b: b.run["private_dns"].update(nameserver="127.0.0.2"), "PTR did not use the verified private loopback namespace"),
            (lambda b: b.run["resolv"].update(path="/etc/other.conf"), "wrong original private PTR nameserver fixture"),
            (lambda b: b.case["queries"][0].update(exchanges=[]), "missing or excessive original Resolver PTR exchanges"),
            (lambda b: b.case["queries"][1]["original_connection"]["socket"]["peer"].update(pid=21), "original client socket"),
        ):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as root:
                bundle = Control(Path(root).resolve(), PTR_CAPTURE.directions["C-to-Rust"], PTR_CAPTURE)
                bundle.verify()
                change(bundle)
                with self.assertRaisesRegex(ValueError, error):
                    bundle.verify()


if __name__ == "__main__":
    unittest.main()
