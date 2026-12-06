"""Check that PILS evidence capture owns its probe through both checkpoints."""

from pathlib import Path
import sys
import tempfile
import unittest

from daemon_compare.pils_contract import OBSERVATIONS, PHASES, transcript
from daemon_compare.processes import Harness
from pils_daemons import capture_probe


PROBE = """import os, sys
with open(os.environ['GNUNET_PILS_EVIDENCE_GATE'], 'rb', buffering=0) as gate:
    print('PILS evidence ready', file=sys.stderr, flush=True)
    if gate.read(1) != b'G':
        sys.exit(1)
    print(sys.argv[1], flush=True)
    if gate.read(1) != b'G':
        sys.exit(1)
"""


class ObservedImages:
    def capture(self, process, binary):
        if process.poll() is not None:
            raise ValueError("probe retired before capture")
        return {"binary": binary}


class PilsProcessCapture(unittest.TestCase):
    def test_live_probe_held_until_successful_transcript_is_observed(self):
        peer = b"0" * 64
        name, _, suffix = OBSERVATIONS[0]
        expected = transcript(peer, suffix)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with Harness(path, {}, ObservedImages()) as harness:
                outcome = capture_probe(harness, name, [sys.executable, "-c", PROBE, expected.decode().rstrip("\n")],
                                        expected, path, {})
                self.assertEqual(outcome.read_bytes(), expected)
                report, = harness.commands
                self.assertTrue(all(report[phase] == {"binary": sys.executable} for phase in PHASES))
                self.assertEqual(report["exit_code"], 0)
                self.assertFalse((path / "capture-gate").exists())

    def test_stale_or_partial_transcript_refuses_before_the_final_capture(self):
        peer = b"0" * 64
        name, _, suffix = OBSERVATIONS[1]
        for addresses in (b"addresses=fed", b"addresses=tcp://127.0.0.1:1234,udp://127.0.0.1:1235"):
            with self.subTest(addresses=addresses), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                line = transcript(peer, addresses).decode().rstrip("\n")
                with self.assertRaisesRegex(ValueError, "unexpected PILS checkpoint transcript"):
                    with Harness(path, {}, ObservedImages()) as harness:
                        capture_probe(harness, name, [sys.executable, "-c", PROBE, line],
                                      transcript(peer, suffix), path, {})
                report, = harness.commands
                self.assertIn(PHASES[0], report)
                self.assertNotIn(PHASES[1], report)
                self.assertEqual(harness.cleanup_errors, [])
                self.assertFalse((path / "capture-gate").exists())


if __name__ == "__main__":
    unittest.main()
