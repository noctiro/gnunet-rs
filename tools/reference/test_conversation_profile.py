"""Conversation build and configuration contracts; no processes or sockets."""
import configparser
import json
from pathlib import Path
import platform
import tempfile
import unittest

import conversation_build as build
import conversation_daemons as runtime
import conversation_profile as topology


class ConversationProfile(unittest.TestCase):
    def test_selected_build_contains_caller_arm_and_phone_dependencies(self):
        for name in ("gnunet-service-arm", "gnunet-service-setu", "gnunet-service-revocation",
                     "gnunet-service-conversation", "gnunet-conversation", "gnunet-communicator-tcp",
                     "gnunet_plugin_gnsrecord_conversation"):
            self.assertIn(name, build.MESON_TARGETS)
        self.assertNotIn("gnunet-helper-audio-record", build.MESON_TARGETS)
        self.assertNotIn("gnunet-helper-audio-playback", build.MESON_TARGETS)

    def test_cadet_selection_preserves_shared_startup_order_and_caller_isolation(self):
        for backend, excluded in (("c", "rust.service.cadet"), ("rust", "c.service.cadet")):
            with self.subTest(backend=backend):
                backbone = [service.artifact for service in topology.backbone(backend)]
                selected = backend + ".service.cadet"
                self.assertLess(backbone.index("c.service.core"), backbone.index(selected))
                self.assertLess(backbone.index(selected), backbone.index("c.service.gns"))
                self.assertNotIn("c.service.arm", backbone)
                self.assertNotIn("c.service.conversation", backbone)
                self.assertNotIn("rust.service.conversation", backbone)
                required = topology.required_participants(backend)
                self.assertTrue({"c.service.arm", "c.service.conversation", "rust.service.conversation",
                                 "rust.cli.gns", selected} <= required)
                self.assertNotIn(excluded, required)

    def test_c_build_must_have_used_the_approved_profile_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory) / Path(topology.__file__).name
            old.write_text("# different build profile\n")
            old_ref = build.reference(old)
            index = Path(directory) / "c.json"
            index.write_text(json.dumps({
                "schema": 1, "status": "passed", "kind": "normal-binary-build", "build_executed": True,
                "native_system": platform.system(), "native_machine": platform.machine(),
                "implementation": "c", "official_revision": topology.REVISION,
                "underlying_receipts": [old_ref], "source_bindings": [old_ref],
            }))
            manifest = {"schema": 1, "profile": runtime.selected_profile("c"),
                        "official_revision": topology.REVISION, "gns_probe": "rust-normal-cli-with-owned-c-arm",
                        "device": False, "reverse_peer": False, "build_receipts": {"c": build.reference(index)}}
            with self.assertRaisesRegex(runtime.Blocked, "does not bind the approved Conversation profile"):
                runtime.Inputs(manifest, "c", profile_digest=build.digest(topology.__file__)[0])

    def test_arm_cannot_manage_services_from_the_node_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            node = {"root": Path(directory), "sections": {
                "ARM": {"UNIXPATH": str(Path(directory) / "arm.sock"),
                        "GLOBAL_PREFIX": "unused", "IMMEDIATE_START": "YES"},
                "OTHER": {"BINARY": "unused", "RUN_PER_USER": "YES", "IMMEDIATE_START": "YES"}}}
            receipt = runtime.arm_config(node)
            config = configparser.ConfigParser(interpolation=None)
            config.read(receipt["config"])
            self.assertEqual((receipt["node"], receipt["artifact"]), ("a", "c.service.arm"))
            self.assertEqual(config.sections(), ["arm"])
            self.assertEqual(config["arm"]["UNIXPATH"], node["sections"]["ARM"]["UNIXPATH"])
            self.assertEqual(config["arm"].getint("PORT"), 0)
            self.assertTrue(config["arm"].getboolean("START_USER_SERVICES"))
            self.assertFalse(config["arm"].getboolean("START_SYSTEM_SERVICES"))
            self.assertNotIn("GLOBAL_PREFIX", config["arm"])
            self.assertNotIn("BINARY", config["arm"])
            self.assertEqual(list(Path(receipt["base_config"]).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
