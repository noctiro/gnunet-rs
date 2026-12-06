import unittest

from lints import standalone_lints, workspace_lints


class WorkspaceLints(unittest.TestCase):
    MANIFEST = """\
[workspace.lints.clippy] # Local exceptions require a reason.
expect_used = "deny"
large_enum_variant = "warn"

[workspace.lints.rust]
future_incompatible = { level = "deny", priority = -1 }
unfulfilled_lint_expectations = "deny"

[workspace.lints.rustdoc]
broken_intra_doc_links = "deny"
[[bin]]
name = "probe"
"""

    def test_standalone_build_preserves_policy_without_other_sections(self):
        rendered = standalone_lints(self.MANIFEST)
        self.assertEqual(workspace_lints(self.MANIFEST),
                         workspace_lints(rendered.replace("[lints.", "[workspace.lints.")))
        self.assertIn('future_incompatible = { level = "deny", priority = -1 }', rendered)
        self.assertNotIn('name = "probe"', rendered)

    def test_incomplete_or_ambiguous_policy_is_refused(self):
        for manifest in (
            self.MANIFEST.replace('expect_used = "deny"\nlarge_enum_variant = "warn"\n', ""),
            self.MANIFEST + '\n[workspace.lints.rust]\nmissing_docs = "deny"\n',
        ):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                standalone_lints(manifest)
