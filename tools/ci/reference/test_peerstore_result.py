"""Exercise the pinned PEERSTORE blocker through runner and CI checks."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import daemon_suite
from peer_tcp_result import require_peer_tcp_case
from peer_udp_result import require_peer_udp_case
from retained_linux_images import RetainedLinuxImages
from test_daemon_suite import runner_report

sys.path.insert(0, str(daemon_suite.TOOLS / "reference"))
from daemon_compare.cases import comparison_case
from daemon_compare.inputs import ClientService
from daemon_compare.peerstore_contract import CLIENTS, MONITOR_BLOCKER, MONITOR_REVISION, affected_c_source, database_file
from daemon_compare.sqlite_witness import MAGIC
import peer_daemons
import peerstore_daemons


def pinned_report(output):
    runner_report(["--output", output], code=1)
    report = json.loads((output / "result.json").read_bytes())
    upstream = {"tag": "v0.29.1", "revision": MONITOR_REVISION, "tracked_sources_clean": True}
    manifest = json.dumps({"kind": report["reference_build_kind"], "upstream": upstream,
                           "source_unchanged": True, "status": "passed"}).encode()
    (output / "reference-build.json").write_bytes(manifest)
    report.update(status="blocked", blockers=[MONITOR_BLOCKER], upstream=upstream,
                  reference_receipt_sha256=sha256(manifest).hexdigest())
    return report


def run_monitor(output, report, *, exit_code=-signal.SIGSEGV, bad_read=False):
    output = output.resolve(strict=True)
    direction = "Rust-to-C"
    rows = report["directions"]
    rows[direction] = {"status": "pending"}
    pair = ClientService(Path("/fixture/client"), Path("/fixture/service"), False, {})
    report["participants"] = {"rust_client": {"path": str(pair.client)}, "c_service": {"path": str(pair.service)}}

    def start(argv, *, stdout, **options):
        serial, name = Path(stdout.name).stem.split("-", 1)
        process = Mock(pid=100 + int(serial))
        process.poll.return_value = None
        if name in CLIENTS:
            stdout.write(b"wrong" if bad_read and name == "read-after-restart" else CLIENTS[name][1])

        def wait(timeout):
            process.poll.return_value = exit_code if name == "peerstore" else 0
            return process.poll.return_value

        process.wait.side_effect = wait
        return process

    def ready(harness, owned, socket, *args, **kwargs):
        name = owned["row"]["name"]
        if name == "peerstore":
            database_file(socket.parent, direction).write_bytes(MAGIC)
        harness.check(name + "-owns-listener", True, {"pid": owned["row"]["pid"], "uid": os.geteuid()})
        harness.check(name + "-listening", True)

    with (patch("subprocess.Popen", side_effect=start),
          patch.object(peerstore_daemons.Harness, "ready_owned_unix", ready),
          patch.object(peerstore_daemons.Harness, "_request_stop", return_value=True),
          comparison_case(rows, direction) as row):
        peerstore_daemons.compare_direction(output / direction, row, pair, direction=direction,
                                            participant=None, images=None, affected=True)
    return rows[direction]


class PeerstoreBlocker(TestCase):
    def test_only_the_clean_pinned_source_is_affected(self):
        with TemporaryDirectory() as directory:
            report = pinned_report(Path(directory) / "peerstore/pinned")
            self.assertTrue(affected_c_source(report))
            for target, field, value in ((report, "reference_build_kind", daemon_suite.BUILD_ORIGINS["published"]),
                                         (report["upstream"], "revision", "other"), (report["upstream"], "tag", "other"),
                                         (report["upstream"], "tracked_sources_clean", False)):
                with self.subTest(field=field), patch.dict(target, {field: value}):
                    self.assertFalse(affected_c_source(report))

    def test_shutdown_must_be_requested_and_remaining_peers_must_stop_cleanly(self):
        def node(name, code, *, premature=False):
            process = Mock()
            process.poll.return_value = code if premature else None
            process.wait.return_value = code
            actor = {"process": process, "row": {"name": name}}
            return SimpleNamespace(services=[(actor, None)], stop_status=lambda actor: 0)

        harness = peer_daemons.Harness(Path(), {})
        with (patch.object(harness, "close_logs"), patch.object(harness, "_request_stop", return_value=True)):
            def retire(*, affected=True, premature=False, other=0):
                nodes = (node("c-peerstore", -signal.SIGSEGV, premature=premature), node("rust-node", other))
                return peer_daemons.stop_peers(harness, nodes, affected=affected)

            self.assertTrue(retire())
            self.assertEqual([check["name"] for check in harness.checks], [
                "c-peerstore-stopped-on-request", "rust-node-graceful-exit", "rust-node-stopped-on-request",
            ])
            for options in ({"affected": False}, {"premature": True}, {"other": -signal.SIGSEGV}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    retire(**options)

    def review(self, output, report, *, code=1, images=False):
        (output / "result.json").write_text(json.dumps(report))
        with redirect_stdout(io.StringIO()) as log:
            daemon_suite.require_comparison_result(output, output.parent.name, "pinned", code, retain_evidence=images)
        self.assertIn(MONITOR_BLOCKER, log.getvalue())

    def test_monitor_requires_exact_closed_transcript_and_successful_recovery(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "peerstore/pinned"
            report = pinned_report(output)
            row = run_monitor(output, report)
            self.assertEqual(row["status"], "blocked")
            self.review(output, report)
            with self.assertRaises(ValueError):
                self.review(output, report, code=0)
            for field, value in (("exit_code", -signal.SIGABRT), ("stop_signal", "SIGTERM"), ("forced_kill", True)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    changed = deepcopy(report)
                    changed["directions"]["Rust-to-C"]["commands"][0][field] = value
                    self.review(output, changed)
            monitor = row["commands"][3]
            altered = CLIENTS["monitor-replacement"][1].replace(b"closed=yes", b"closed=no")
            (output / "Rust-to-C" / monitor["stdout"]).write_bytes(altered)
            monitor["stdout_sha256"] = sha256(altered).hexdigest()
            with self.assertRaisesRegex(ValueError, "monitor-replacement"):
                self.review(output, report)

    def test_monitor_binds_canonical_configuration_under_symlinked_parent(self):
        with TemporaryDirectory() as directory:
            parent = Path(directory)
            alias = parent / "alias"
            real = parent / "real"
            real.mkdir()
            alias.symlink_to(real, target_is_directory=True)
            output = alias / "peerstore/pinned"
            report = pinned_report(output)
            row = run_monitor(output, report)
            self.review(output, report)
            self.review(output.resolve(), report)
            row["commands"][0]["argv"][2] = str(real / "other.conf")
            with self.assertRaisesRegex(ValueError, "unbound PEERSTORE service"):
                self.review(output, report)

    def test_other_exits_and_failed_recovery_are_runner_failures(self):
        for options in ({"exit_code": -signal.SIGABRT}, {"bad_read": True}):
            with self.subTest(options=options), TemporaryDirectory() as directory:
                output = Path(directory) / "peerstore/pinned"
                row = run_monitor(output, pinned_report(output), **options)
                self.assertEqual(row["status"], "failed")
                self.assertNotIn("blocker", row)

    def test_peer_shutdown_requires_the_pinned_crash_and_cannot_qualify_for_release(self):
        for profile, release in (("peer_tcp", require_peer_tcp_case), ("peer_udp", require_peer_udp_case)):
            with self.subTest(profile=profile), TemporaryDirectory() as directory:
                output = Path(directory) / profile / "pinned"
                report = pinned_report(output)
                name = "ipv4-c-dials"
                row = report["cases"][name]
                row.update(status="blocked", blocker=MONITOR_BLOCKER)
                row["checks"] = [check for check in row["checks"] if check["name"] not in
                                 ("c-peerstore-graceful-exit", "c-peerstore-socket-removed")]
                service = next(command for command in row["commands"] if command["name"] == "c-peerstore")
                service["exit_code"] = -signal.SIGSEGV
                self.review(output, report)
                self.review(output, report, images=True)
                with self.assertRaises(ValueError):
                    release(output / name, name, row, report, images=RetainedLinuxImages(output))
                for target, field, value in ((service, "exit_code", 0), (service, "stop_signal", "SIGKILL"),
                                             (row, "blocker", "unknown"), (row, "cleanup_errors", ["failed"]),
                                             (report, "blockers", []), (report["upstream"], "revision", "other")):
                    with self.subTest(field=field), patch.dict(target, {field: value}), self.assertRaises(ValueError):
                        self.review(output, report)
                row["checks"] = [check for check in row["checks"] if check["name"] != "rust-core-probe-exchange"]
                with self.assertRaisesRegex(ValueError, "rust-core-probe-exchange"):
                    self.review(output, report)
