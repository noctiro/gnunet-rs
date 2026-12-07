"""Controls for retained mixed UDP runtime evidence; no native actors run."""

from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reference.daemon_compare.peer_topology import CASES, Transport
from peer_udp_result import replay_peer_udp_case, require_live_peer_udp_case, require_peer_udp_case
from retained_linux_images import RetainedLinuxImages
from test_peer_tcp_result import fixture, retain


class RetainedPeerUdp(unittest.TestCase):
    def test_replays_both_dialers_and_families(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for case in CASES:
                with self.subTest(case=case):
                    directory, row, report = fixture(root, case, Transport.UDP)
                    self.assertEqual(require_peer_udp_case(directory, case, row, report, images=RetainedLinuxImages(root)),
                                     {item["peer"] for item in row["peers"].values()})

    def test_live_case_requires_original_udp_bindings_without_retained_images(self):
        case = "ipv6-c-dials"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, row, report = fixture(root, case, Transport.UDP, capture_images=False)
            self.assertEqual(require_live_peer_udp_case(directory, case, row, report),
                             {item["peer"] for item in row["peers"].values()})
            with self.assertRaisesRegex(ValueError, "malformed original .* evidence"):
                require_peer_udp_case(directory, case, row, report, images=RetainedLinuxImages(root))
            sweep = row["udp_evidence"]["ready"]["before"]
            sweep["c"] = retain(directory, sweep["c"]["path"], b"[[3,999]]")
            with self.assertRaisesRegex(ValueError, "mixed UDP peer"):
                require_live_peer_udp_case(directory, case, row, report)

    def test_replay_projects_only_the_case_files_it_verified(self):
        case = "ipv6-rust-dials"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, row, report = fixture(root, case, Transport.UDP)
            expected = {file.name: sha256(file.read_bytes()).hexdigest() for file in directory.iterdir()}
            (directory / "unrelated.log").write_bytes(b"not evidence")
            result = replay_peer_udp_case(directory, case, row, report, images=RetainedLinuxImages(root))
            self.assertEqual([(entry.path, entry.sha256) for entry in result.artifacts], sorted(expected.items()))
            self.assertEqual(result.peers, {item["peer"] for item in row["peers"].values()})

    def test_original_failure_or_blocker_cannot_project_a_pass(self):
        case = "ipv4-c-dials"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, row, report = fixture(root, case, Transport.UDP)
            for field in ("failure", "blocker"):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "mixed UDP peer runtime"):
                    replay_peer_udp_case(directory, case, row | {field: "unresolved"}, report,
                                         images=RetainedLinuxImages(root))

    def test_rejects_a_replaced_socket_even_if_endpoint_and_exit_match(self):
        case = "ipv6-c-dials"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, row, report = fixture(root, case, Transport.UDP)
            capture = row["udp_evidence"]["after_exchange"]
            table = capture["table"]["path"]
            capture["table"] = retain(directory, table, (directory / table).read_bytes().replace(b" 102 ", b" 202 "))
            for sweep in ("before", "after"):
                ref = capture[sweep]["rust"]
                capture[sweep]["rust"] = retain(directory, ref["path"], b"[[3,202]]")
            with self.assertRaisesRegex(ValueError, "bindings changed"):
                require_peer_udp_case(directory, case, row, report, images=RetainedLinuxImages(root))

    def test_checks_the_original_descriptor_and_probe_transcripts(self):
        case = "ipv4-rust-dials"
        for rejected in ("descriptor", "receive", "unexpected exit"):
            with self.subTest(rejected=rejected), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                directory, row, report = fixture(root, case, Transport.UDP)
                if rejected == "descriptor":
                    sweep = row["udp_evidence"]["ready"]["before"]
                    sweep["c"] = retain(directory, sweep["c"]["path"], b"[[3,999]]")
                elif rejected == "receive":
                    command = next(cmd for cmd in row["commands"] if cmd["name"] == "rust-core-probe")
                    command["stdout_sha256"] = retain(directory, command["stdout"], b"wrong receive\n")["sha256"]
                else:
                    command = next(cmd for cmd in row["commands"] if cmd["name"] == "c-communicator")
                    command["exit_code"] = 0
                with self.assertRaisesRegex(ValueError, "mixed UDP peer"):
                    require_peer_udp_case(directory, case, row, report, images=RetainedLinuxImages(root))


if __name__ == "__main__":
    unittest.main()
