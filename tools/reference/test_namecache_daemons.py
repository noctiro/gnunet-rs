"""Check that NAMECACHE image evidence covers every service epoch."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from daemon_compare.namecache_contract import CHECKPOINTS, SERVICES
from namecache_daemons import require_images


class ServiceImages(unittest.TestCase):
    def test_incomplete_epoch_or_changed_retained_image_is_rejected(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary)
            binary = output / "image"
            binary.write_bytes(b"observed executable")
            digest = sha256(binary.read_bytes()).hexdigest()
            original = str(output / "service")
            argv = [original, "-c", str(output / "namecache.conf")]
            participant = {"path": original, "sha256": digest}
            artifact = {"path": binary.name, "sha256": digest}
            checkpoint = {"argv": argv, "binary": artifact,
                          "mapped_files": [{"artifact": artifact}]}
            fixture = {"name": "fixture", "one_shot": True}
            epochs = [{"name": name, "one_shot": False, "argv": argv,
                       **dict.fromkeys(CHECKPOINTS, checkpoint)} for name in SERVICES]
            row = {"commands": [fixture, *epochs]}
            images = SimpleNamespace(output=output)

            require_images(images, row, "c_service", participant)
            self.assertEqual(row["linux_image_capture"]["matched"], dict.fromkeys(SERVICES, "c_service"))
            self.assertEqual(row["linux_image_capture"]["unobserved_one_shot"], ["fixture"])
            row.pop("linux_image_capture")

            del epochs[-1][CHECKPOINTS[1]]
            with self.assertRaisesRegex(ValueError, r"namecache-after-delete"):
                require_images(images, row, "c_service", participant)
            epochs[-1][CHECKPOINTS[1]] = checkpoint

            binary.write_bytes(b"replacement executable")
            with self.assertRaises(ValueError):
                require_images(images, row, "c_service", participant)
            self.assertNotIn("linux_image_capture", row)


if __name__ == "__main__":
    unittest.main()
