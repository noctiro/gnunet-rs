"""Exercise the native lifecycle probe's restart requirement."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from run_native import probe
from test_lifecycle import listening_inventory


class NativeLifecycle(unittest.TestCase):
    def test_rejects_a_new_identity_after_restart(self):
        identities = iter(("a" * 64, "b" * 64))

        def launch(args, **_):
            _executable, option, token, state, _ipc = args
            outbound = option == "--gnunet-outbound-lifecycle-probe"
            (state / f"gnunet-lifecycle-{token}.json").write_text(json.dumps({
                "token": token, "ok": True, "peer": next(identities),
                "listeners": [] if outbound else listening_inventory(),
            }), encoding="utf-8")

        with TemporaryDirectory() as directory, patch("run_native.subprocess.run", side_effect=launch):
            scratch = Path(directory)
            evidence = scratch / "macos"
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                probe(scratch / "Consumer", evidence, scratch)
            self.assertTrue((evidence / "receipt-1.json").is_file())
            self.assertTrue((evidence / "receipt-2.json").is_file())


if __name__ == "__main__":
    unittest.main()
