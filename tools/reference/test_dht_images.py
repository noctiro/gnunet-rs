"""DHT SQLite capture must bind the original and restarted service images."""

import copy
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, Mock, patch

import dht_daemons
from daemon_compare.dht_contract import CacheMode, DHT_SQLITE_CASES, dht_daemon_roles
from dht.images import qualify_images


class DhtImageCaptureTests(unittest.TestCase):
    def test_capture_can_select_any_sqlite_case_on_its_own(self):
        for case, (direction, mode) in DHT_SQLITE_CASES.items():
            with self.subTest(case=case), TemporaryDirectory() as tmp:
                output = Path(tmp).resolve()
                args = SimpleNamespace(output=output, reference=output / "receipt",
                                       expect_origin="pinned", capture_linux_images=True)
                executables = {}
                for role in dht_daemons.ROLES:
                    binary = output / ("rust-" + role)
                    binary.touch()
                    setattr(args, "rust_" + role, binary)
                    setattr(args, "rust_" + role + "_build_log", output / (role + ".jsonl"))
                    executables[role] = output / ("c-" + role)
                report = {"cases": {case: {"status": "pending"}}, "participants": {}}
                reference = Mock(executables=executables,
                                 statistics={"service": output / "c-statistics"}, environment={})

                with (patch.object(dht_daemons.ReferenceBuild, "load", return_value=reference),
                      patch.multiple(dht_daemons, require_private_network=DEFAULT, bind_build_logs=DEFAULT,
                                     verify_digests=DEFAULT, Images=DEFAULT, compare_sqlite=DEFAULT,
                                     qualify_images=DEFAULT) as stubs):
                    images = stubs["Images"].return_value
                    images.output = output
                    dht_daemons.run(args, report)

                    stubs["Images"].assert_called_once_with(output, with_argv=True)
                    compare = stubs["compare_sqlite"]
                    compare.assert_called_once()
                    self.assertEqual(compare.call_args.kwargs["mode"], CacheMode(mode))
                    self.assertIs(compare.call_args.kwargs["images"], images)
                    row = report["cases"][case]
                    stubs["qualify_images"].assert_called_once_with(output, row, report["participants"], direction)
                    self.assertEqual(row["status"], "passed")

    def test_original_and_restarted_images_must_match_their_bound_actors(self):
        for direction in ("C-to-Rust", "Rust-to-C"):
            with self.subTest(direction=direction), TemporaryDirectory() as tmp:
                output = Path(tmp)
                (output / "runtime-images").mkdir()
                participants, commands = {}, []
                for name, role in dht_daemon_roles(direction).items():
                    body = role.encode("ascii")
                    digest = hashlib.sha256(body).hexdigest()
                    path = f"runtime-images/{digest}"
                    (output / path).write_bytes(body)
                    reference = {"path": path, "sha256": digest}
                    executable = f"/comparison/bin/{role}"
                    argv = [executable, "-c", "/comparison/dht.conf"]
                    captured = {"binary": reference, "loaded_files": {}, "argv": argv,
                                "mapped_files": [{"mapped_path": executable, "artifact": reference}]}
                    participants[role] = {"path": executable, "sha256": digest}
                    commands.append({"name": name, "one_shot": False, "argv": argv,
                                     "ready_images": captured, "pre_stop_images": copy.deepcopy(captured)})
                # Monitors may exit normally on the operation's deadline; they
                # are not covered by the long-lived service evidence.
                commands.append({"name": "monitor", "one_shot": False})
                row = {"commands": commands}
                qualify_images(output, row, participants, direction)
                self.assertEqual(row["linux_image_capture"]["matched"], dht_daemon_roles(direction))

                restarted = next(command for command in commands if command["name"] == "dht-restarted")
                saved = restarted["pre_stop_images"]
                restarted["pre_stop_images"] = {"unavailable": "process exited"}
                with self.assertRaisesRegex(ValueError, "dht-restarted image capture incomplete"):
                    qualify_images(output, {"commands": commands}, participants, direction)
                restarted["pre_stop_images"] = saved

                (output / saved["binary"]["path"]).write_bytes(b"substituted")
                with self.assertRaisesRegex(ValueError, "input changed"):
                    qualify_images(output, {"commands": commands}, participants, direction)


if __name__ == "__main__":
    unittest.main()
