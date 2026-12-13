"""Check caller-only Meson target selection and the bound C probe build."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import build_api_probe
import build_core_traffic as traffic
import build_dns_client as dns
import build_dv_core_client as dv
import build_fs_metadata_reader as fs
import build_reference as builder
import build_secretsharing_singleton_client as singleton
from daemon_compare.inputs import ReferenceBuild, verify_digests
from daemon_compare.peer_topology import Transport
import fs_directory_scanner as scanner
from reference.build_targets import (
    CORE_LIBRARY, DATACACHE_LIBRARY, DATASTORE_LIBRARY, DNS_LIBRARY, NAT_LIBRARY, PEERSTORE_LIBRARY,
    PILS_LIBRARIES, SECRETSHARING_LIBRARY, STATISTICS_CONFIGS, STATISTICS_LIBRARIES, STATISTICS_TARGETS,
    TRANSPORT_APPLICATION_LIBRARY, TRANSPORT_COMMUNICATOR_LIBRARY, TRANSPORT_CONFIG,
    TRANSPORT_MONITOR_LIBRARY, TRANSPORT_SERVICE, Executable,
)
from reference.layout import CONFIG_HEADER, FS_LIBRARY, PUBLIC_CONFIG_HEADER, UTIL_LIBRARY


class CoreTrafficBuild(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.output = root / "driver"
        self.receipt = self.output / "build-result.json"
        self.probe = traffic.PROBES[Transport.TCP.profile]
        settings = {name: str(root / name) for name in ("source", "build", "prefix")}
        settings["build_environment"] = {"CC": shlex.quote(sys.executable)}
        self.reference = Mock(profile=self.probe.profile, receipt=settings, digests={}, environment={})
        self.reference.receipt_identity.return_value = "pinned"
        header, _, libraries = self.probe._link_inputs(self.reference)
        for path in (header, *libraries):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"reference")
            self.reference.digests[path] = builder.sha256(path)
        self.check = Mock(return_value=0)

    def invoke(self, argv, *, env, stdout, timeout):
        if "-o" in argv:
            executable = Path(argv[-1])
            executable.write_bytes(b"driver")
            executable.chmod(0o700)
        elif "--version" not in argv:
            self.assertEqual(argv, [str(Path(stdout.name).with_name(self.probe.program)), "--check-pacing"])
            self.assertIs(env, self.reference.environment)
            self.assertEqual(timeout, 10)
            return self.check()
        return 0

    def test_automatic_build_checks_once_and_reuse_requires_matching_success(self):
        with patch.object(builder, "run_build_command", self.invoke):
            driver = self.probe.build(self.reference, self.output)
            self.assertEqual(self.probe.load_build(self.reference, self.receipt)[0], driver)
        self.check.assert_called_once_with()
        report = json.loads(self.receipt.read_bytes())
        check = report["commands"].pop()
        for altered in ([], [check | {"exit_code": 1}], [check | {"argv": [str(driver)]}]):
            builder.save(self.receipt, report | {"commands": report["commands"] + altered})
            with self.assertRaisesRegex(ValueError, "self-test"):
                self.probe.load_build(self.reference, self.receipt)

    def test_failed_or_interrupted_check_never_publishes_success(self):
        self.check.side_effect = [1, subprocess.TimeoutExpired("self-test", 10)]
        for error in (ValueError, subprocess.TimeoutExpired):
            with self.subTest(error=error), patch.object(builder, "run_build_command", self.invoke):
                output = self.output / error.__name__
                receipt = output / "build-result.json"
                with self.assertRaises(error):
                    traffic.build(self.reference, output)
                report = json.loads(receipt.read_bytes())
                self.assertEqual(report["status"], "failed")
                self.assertIn("failure", report)
                self.assertNotIn("executable", report)
                self.assertTrue((output / "self-test.log").is_file())
                with self.assertRaises(ValueError):
                    self.probe.load_build(self.reference, receipt)


class CallerBuild(unittest.TestCase):
    def test_caller_uses_only_the_bound_official_library_profile(self):
        for probe, target, linked, extra in (
            (singleton.PROBE, "gnunetsecretsharing", (SECRETSHARING_LIBRARY,), (DATACACHE_LIBRARY,)),
            (dns.PROBE, "gnunetdns", (DNS_LIBRARY,), ()),
            (fs.PROBE, "gnunetfs", (FS_LIBRARY, DATASTORE_LIBRARY), (DATACACHE_LIBRARY,)),
            (scanner.PROBE, "gnunetfs", (FS_LIBRARY,), (DATASTORE_LIBRARY, DATACACHE_LIBRARY)),
        ):
            with self.subTest(profile=probe.profile), tempfile.TemporaryDirectory() as directory:
                self.check_build(Path(directory).resolve(), probe, target, linked, extra)

    def test_dv_caller_binds_to_the_normal_transport_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            self.check_build(
                Path(directory).resolve(), dv.PROBE, ("gnunetcore", "gnunettransportapplication"),
                (CORE_LIBRARY, TRANSPORT_APPLICATION_LIBRARY),
                (TRANSPORT_COMMUNICATOR_LIBRARY, PEERSTORE_LIBRARY, *PILS_LIBRARIES,
                 NAT_LIBRARY, TRANSPORT_MONITOR_LIBRARY),
                roles={
                    "client": Executable("src/cli/transport/gnunet-transport", "bin"),
                    "service": TRANSPORT_SERVICE,
                }, configs=(TRANSPORT_CONFIG,),
            )

    def check_build(self, root, probe, targets, linked, extra, *, roles=None, configs=()):
        output, prefix, source = (root / name for name in ("out", "prefix", "source"))
        build = output / "build"
        profile = probe.profile
        source.mkdir()
        suffix = ".dylib" if sys.platform == "darwin" else ".so"
        compiler = root / "test cc"
        compiler.write_bytes(b"test compiler")
        compiler.chmod(0o700)
        roles = roles or {}
        executables = (*STATISTICS_TARGETS.values(), *roles.values())
        targets = (targets,) if isinstance(targets, str) else targets

        def write(relative, contents=None):
            path = build / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(path.name if contents is None else contents)
            return path

        def meson(_output, name, argv, _env, timeout=None):
            if name == "meson-build":
                self.assertEqual(argv[argv.index("-j") + 2:],
                                 [*(Path(item.build_path).name for item in executables), *targets])
                for item in executables:
                    write(item.build_path).chmod(0o700)
                for path, stem in (*STATISTICS_LIBRARIES, *linked, *extra):
                    write(Path(path) / (stem + suffix))
                for config in (*STATISTICS_CONFIGS, *configs, PUBLIC_CONFIG_HEADER):
                    write(config)
                version = builder.TAG.removeprefix("v")
                write(CONFIG_HEADER, f'#define PACKAGE_VERSION "{version}"\n')
            return {"name": name, "exit_code": 0}

        receipt = output / "build-result.json"
        upstream = {"tag": builder.TAG}
        with (patch.object(builder, "recorded_source_state", return_value=upstream),
              patch.object(builder, "run_logged", side_effect=meson), redirect_stdout(io.StringIO()),
              patch.dict(os.environ, {"CC": shlex.quote(str(compiler))}, clear=True)):
            status = builder.build_reference(source=source, output=output, prefix=prefix, meson="meson",
                                             ninja=None, jobs=1, deps_prefix=None, profiles=(profile,))
        self.assertEqual(status, 0, json.loads(receipt.read_bytes()).get("failure"))

        def staged(libraries):
            return [prefix / "lib" / (stem + suffix) for _, stem in libraries]

        direct = staged((*linked, UTIL_LIBRARY))
        additional = staged(extra)

        def compile_probe(probe_output, name, argv, _env, *, timeout):
            self.assertEqual(argv[0], str(compiler))
            if name == "compile":
                self.assertIn(str(probe.source), argv)
                self.assertIn("-I" + str((build / PUBLIC_CONFIG_HEADER).parent), argv)
                self.assertEqual(argv[-len(direct) - 2:-2], list(map(str, direct)))
                executable = Path(argv[-1])
                executable.write_bytes(b"test executable")
                executable.chmod(0o700)
            log = probe_output / (name + ".log")
            log.write_text(name)
            return {"name": name, "exit_code": 0, "log": str(log)}

        with (patch("daemon_compare.inputs.recorded_source_state", return_value=upstream),
              patch.object(build_api_probe, "run_logged", side_effect=compile_probe)):
            reference = ReferenceBuild.load(receipt, profile, expected_origin="pinned")
            self.assertEqual(reference.executables, {
                role: prefix / item.install_dir / Path(item.build_path).name
                for role, item in roles.items()
            })
            self.assertEqual(reference.plugins, ())
            for path in additional:
                self.assertIn(path, reference.digests)
            probe_output = root / "probe"
            executable = probe.build(reference, probe_output)
            probe_receipt = probe_output / "build-result.json"
            result = json.loads(probe_receipt.read_bytes())
            self.assertEqual(result["status"], "passed")
            self.assertEqual(result["reference_receipt"], reference.receipt_identity())
            for path in direct:
                self.assertEqual(result["inputs"][str(path)], reference.digests[path])
            self.assertEqual(result["executable"], {"path": str(executable), "sha256": builder.sha256(executable)})

            loaded, digests = probe.load_build(reference, probe_receipt)
            self.assertEqual(loaded, executable)
            self.assertTrue(digests.keys().isdisjoint(reference.digests))
            verify_digests(digests)

            other_receipt = receipt.with_name("other-build-result.json")
            other_receipt.write_bytes(reference.raw)
            other_reference = ReferenceBuild.load(other_receipt, profile, expected_origin="pinned")
            with self.assertRaisesRegex(ValueError, "does not match the selected reference inputs"):
                probe.load_build(other_reference, probe_receipt)

            executable.write_bytes(b"changed driver")
            with self.assertRaisesRegex(ValueError, "daemon comparison input changed"):
                verify_digests(digests)

            (additional or direct)[0].write_bytes(b"unbound library")
            with self.assertRaisesRegex(ValueError, "(official reference inputs changed|daemon comparison input changed)"):
                probe.build(reference, root / "changed")


if __name__ == "__main__":
    unittest.main()
