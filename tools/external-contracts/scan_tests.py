#!/usr/bin/env python3
"""Controls for protocol registry and C source discovery."""
import tempfile
import unittest
from pathlib import Path

from scan import discover, registry


class SourceDiscoveryControls(unittest.TestCase):
    def fixture(self, root):
        (root / "src/include").mkdir(parents=True)
        (root / "src/service/core").mkdir(parents=True)
        (root / "src/service/rest").mkdir(parents=True)
        (root / "meson.build").write_text("project('fixture', 'c')\n")
        (root / "meson.options").write_text("option('conditional', type: 'boolean')\n")
        (root / "meson_options.txt").symlink_to("meson.options")
        (root / "src/include/gnunet_protocols.h").write_text(
            "#define GNUNET_MESSAGE_TYPE_CORE_INIT 64\n"
            "#define GNUNET_MESSAGE_TYPE_ALIAS 64\n"
            "#define GNUNET_MESSAGE_TYPE_PSYC_MESSAGE_HEADER \\\n692 // inline comment\n"
            "#ifdef CONDITIONAL\n#define GNUNET_MESSAGE_TYPE_FAKE 955\n#endif\n")
        (root / "src/service/core/main.c").write_text(
            "/* GNUNET_MESSAGE_TYPE_GHOST */\n"
            "const char *s = \"GNUNET_MESSAGE_TYPE_GHOST\";\n"
            "GNUNET_MESSAGE_TYPE_CORE_\\\nINIT;\n"
            "// continued comment \\\nGNUNET_MESSAGE_TYPE_GHOST\n"
            "#if 0\nGNUNET_MESSAGE_TYPE_FAKE;\n#endif\n")
        (root / "src/service/rest/plugin.c").write_text('const char *route = "/identity";\n')

    def test_real_C_splicing_literals_aliases_and_physical_lines(self):
        with tempfile.TemporaryDirectory(prefix="gnunet-contract-scan-") as temporary:
            root = Path(temporary)
            self.fixture(root)
            result = discover(root)
            rows = {row["id"]: row for row in result["registry"]}
            self.assertEqual(rows["CORE_INIT"]["number"], rows["ALIAS"]["number"])
            self.assertEqual(rows["PSYC_MESSAGE_HEADER"]["number"], 692)
            self.assertEqual(rows["CORE_INIT"]["source_references"][0]["line"], 3)
            self.assertEqual(rows["FAKE"]["source_references"][0]["line"], 8)
            self.assertFalse(result["unregistered_source_tokens"])
            self.assertIn("src/service/rest/plugin.c", result["C_files"])
            self.assertFalse(result["scan_policy"]["preprocessor_conditions_evaluated"])
            self.assertEqual(result["source_aliases"], {"meson_options.txt": "meson.options"})

    def test_new_source_unknown_message_and_meson_options_change_discovery(self):
        with tempfile.TemporaryDirectory(prefix="gnunet-contract-drift-") as temporary:
            root = Path(temporary)
            self.fixture(root)
            original = discover(root)
            (root / "src/service/rest/other.c").write_text("GNUNET_MESSAGE_TYPE_NEW_EXTERNAL;\n")
            added = discover(root)
            self.assertNotEqual(original, added)
            self.assertIn("GNUNET_MESSAGE_TYPE_NEW_EXTERNAL", added["unregistered_source_tokens"])
            (root / "meson.options").write_text("option('different', type: 'boolean')\n")
            self.assertNotEqual(added["input_files"], discover(root)["input_files"])

    def test_unsafe_reference_alias_or_extra_path_cannot_escape_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="gnunet-contract-alias-") as temporary:
            root = Path(temporary)
            self.fixture(root)
            with self.assertRaises(ValueError):
                discover(root, ["../outside"])
            alias = root / "src/service/core/alias.c"
            alias.symlink_to("main.c")
            with self.assertRaises(ValueError):
                discover(root)

    def test_registry_unknown_expressions_and_duplicates_are_not_silently_dropped(self):
        for text in ("#define GNUNET_MESSAGE_TYPE_X (64 + 1)\n",
                     "#define GNUNET_MESSAGE_TYPE_X 1\n#define GNUNET_MESSAGE_TYPE_X 2\n"):
            with self.assertRaises(ValueError):
                registry(text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
