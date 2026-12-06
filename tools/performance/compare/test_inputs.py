"""Ensure the C profile reported by a benchmark matches the actual build command."""

from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import inputs
from inputs import reference_build_type


class ReferenceBuildType(TestCase):
    def test_missing_or_conflicting_setup_type_cannot_claim_release(self):
        for flags in ([], ["--buildtype=debugoptimized"], ["--buildtype=release"] * 2):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "Meson setup"):
                reference_build_type({"build_type": "release", "commands": [
                    {"name": "meson-setup", "argv": ["meson", "setup", *flags]},
                ]})

    def test_optimization_is_retained_from_a_historical_setup_command(self):
        self.assertEqual(reference_build_type({"commands": [
            {"name": "meson-setup", "argv": ["meson", "setup", "--buildtype=debugoptimized"]},
        ]}), "debugoptimized")

    def test_inputs_require_release_before_binding_rust_actors(self):
        cases = {
            "debugoptimized": {"commands": [
                {"name": "meson-setup", "argv": ["meson", "setup", "--buildtype=debugoptimized"]},
            ]},
            "unknown build type": {},
        }
        for reason, receipt in cases.items():
            with (self.subTest(reason=reason),
                  patch.object(inputs, "reference_actors", return_value=SimpleNamespace(receipt=receipt)),
                  patch.object(inputs, "workspace_source") as rust_source,
                  self.assertRaisesRegex(ValueError, f"--build-type release.*{reason}")):
                inputs.Inputs.load(Path(__file__), "statistics", None, {}, targets={}, receipts={})
            rust_source.assert_not_called()
