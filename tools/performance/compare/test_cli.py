"""Check direct Hyperfine execution and the version 2 export boundary."""

import json
from pathlib import Path
import os
import shlex
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cli import Command, commands, exact_stdout, measure


LABELS = ("official C", "native Rust")
EXPECTED = b"metric 42\n"


def result(label, command):
    def sample(wall, rss):
        return {"exit_code": 0, **{name: {"value": value, "unit": "second"} for name, value in
                {"time_wall_clock": wall, "time_cpu": 0.02, "time_user": 0.01,
                 "time_system": 0.01}.items()}, "memory_peak_resident": {"value": rss, "unit": "byte"}}

    row = {"name": label, "command": shlex.join(command.argv),
           "measurements": [sample(0.1, 4096), sample(0.2, 8192)]}
    if command.environment:
        row["environment"] = command.environment
    return row


class RecordedHarness:
    def __init__(self, output, version, data):
        self.output = output
        self.version = version
        self.data = data
        self.calls = []
        self.fail_at = None
        self.env = {"LC_ALL": "C", "TMPDIR": str(output)}

    def command(self, name, argv, *, timeout):
        self.calls.append((name, argv, timeout, None, None))
        assert name == "hyperfine-version"
        return self.version

    def command_logs(self, name, argv, *, timeout, env=None, stdin=None):
        self.calls.append((name, argv, timeout, env, stdin))
        if name != "hyperfine-cli":
            path = self.output / f"{name}.stdout"
            path.write_bytes(b"unexpected\n" if name == self.fail_at else EXPECTED)
            return SimpleNamespace(stdout=path)
        path = next(arg.removeprefix("--export-json=") for arg in argv[1:]
                    if arg.startswith("--export-json="))
        Path(path).write_text(json.dumps(self.data), encoding="utf-8")

    def check(self, name, passed):
        if not passed:
            raise ValueError(name)


@unittest.skipUnless(os.name == "posix", "the shell-free runner targets POSIX")
class CliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="gnunet cli test.")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.tool = self.root / "selected hyperfine"
        self.tool.touch(mode=0o700)
        self.export = self.root / "cli samples.json"
        self.pairs = {
            LABELS[0]: Command(("/C's bin/get", "", "a; $(bad)"),
                               {"LD_LIBRARY_PATH": "/c's libs", "KEY": "val=ue", "EMPTY": ""}),
            LABELS[1]: Command(("/Rust bin/get", "--config", "/abc \"with\"\\s.conf"), {}),
        }

    def capture(self, version, data):
        return RecordedHarness(self.root, version, data)

    def data(self):
        return {"schema_version": 2, "results": [result(label, command) for label, command in self.pairs.items()]}

    def measure(self, harness, output=None, stdin=None, **options):
        return measure(harness, self.tool, self.pairs, exact_stdout(EXPECTED), output=output or self.export,
                       runs=2, warmup=1, timeout=5, stdin=stdin, **options)

    def test_export_preserves_group_order_direct_argv_environment_and_metrics(self):
        data = self.data()
        stdin = self.root / "input with spaces.bin"
        stdin.write_bytes(b"\x00\xF0")
        harness = self.capture(b"hyperfine 2.0.0\n", data)
        report = self.measure(harness, stdin=stdin)
        self.assertEqual(report["group_order"], list(LABELS))
        self.assertEqual(report["raw_json"], self.export.name)
        self.assertEqual(report["hyperfine_version"], "2.0.0")
        self.assertEqual(json.loads(self.export.read_bytes()), data)
        for result in report["results"].values():
            self.assertAlmostEqual(result["wall_seconds"]["median"], 0.15)
            self.assertEqual(result["cpu_seconds_mean"], {"total": 0.02, "user": 0.01, "system": 0.01})
            self.assertEqual(result["peak_resident_bytes_median"], 6144)
            self.assertEqual(result["peak_resident_bytes_max"], 8192)
        self.assertEqual([call[0] for call in harness.calls], ["hyperfine-version", "hyperfine-before-1",
                         "hyperfine-before-2", "hyperfine-cli", "hyperfine-after-1", "hyperfine-after-2"])
        _, argv, timeout, env, _ = harness.calls[3]
        self.assertEqual(timeout, 5)
        self.assertEqual(argv[0], self.tool)
        self.assertIsNone(env)
        for flag in ("--shell=none", "--output=pipe", "--runs=2", "--warmup=1", "--metrics=time"):
            self.assertIn(flag, argv)
        self.assertIn(f"--input={stdin}", argv)
        self.assertNotIn("--ignore-failure", argv)
        for index, (label, command) in enumerate(self.pairs.items()):
            group = argv[-6 + 3 * index:][:3]
            self.assertEqual(group[0], f"--command-name={label}")
            self.assertEqual(dict(word.split("=", 1) for word in shlex.split(group[1].removeprefix("--env="))),
                             command.environment)
            self.assertEqual(tuple(shlex.split(group[2])), command.argv)
            expected = command.argv, timeout, harness.env | command.environment, stdin
            self.assertEqual(harness.calls[1 + index][1:], expected)
            self.assertEqual(harness.calls[4 + index][1:], expected)

    def test_pairs_are_direct_commands_in_trial_order(self):
        programs = {"c": Path("/ref/bin/tool"), "rust": Path("/rust/bin/tool")}
        environment = {"GNUNET_PREFIX": "/ref"}
        pairs = commands(programs, ["-c", Path("/one.conf")], environment, ("rust", "c"))
        environment.clear()
        self.assertEqual(list(pairs), ["rust", "c"])
        self.assertEqual(pairs["c"], Command(("/ref/bin/tool", "-c", "/one.conf"), {"GNUNET_PREFIX": "/ref"}))
        self.assertEqual(pairs["rust"], Command(("/rust/bin/tool", "-c", "/one.conf"), {}))

    def test_verifiers_follow_command_labels_before_and_after_timing(self):
        harness = self.capture(b"hyperfine 2.0.0\n", self.data())
        checks = {label: (lambda path, slot=index: path.stem.endswith(f"-{slot}"))
                  for index, label in enumerate(self.pairs, 1)}
        measure(harness, self.tool, self.pairs, checks, output=self.export, runs=2, warmup=1, timeout=5)

    def test_freebsd_zero_invalidates_the_entire_peak_not_the_timing(self):
        data = self.data()
        data["results"][0]["measurements"][0]["memory_peak_resident"]["value"] = 0
        with patch("cli.platform.system", return_value="FreeBSD"):
            groups = self.measure(self.capture(b"hyperfine 2.0.0\n", data))["results"]
        self.assertEqual(groups[LABELS[0]]["rss_unavailable"], "freebsd-zero-ru_maxrss")
        self.assertIsNone(groups[LABELS[0]]["peak_resident_bytes_max"])
        self.assertEqual(groups[LABELS[1]]["peak_resident_bytes_max"], 8192)

    def test_modern_export_keeps_timing_when_rss_is_missing(self):
        data = self.data()
        first, second = data["results"]
        del first["measurements"][0]["memory_peak_resident"]
        for sample in second["measurements"]:
            del sample["memory_peak_resident"]
        harness = self.capture(b"hyperfine 2.0.0\n", data)
        for result in self.measure(harness)["results"].values():
            self.assertAlmostEqual(result["wall_seconds"]["median"], 0.15)
            self.assertIsNone(result["peak_resident_bytes_median"])
            self.assertIsNone(result["peak_resident_bytes_max"])

    def test_output_drift_cannot_be_reported_as_a_comparison(self):
        data = self.data()
        for stage in ("before", "after"):
            with self.subTest(stage=stage):
                harness = self.capture(b"hyperfine 2.0.0\n", data)
                harness.fail_at = "hyperfine-" + stage + "-1"
                verified = []
                with self.assertRaisesRegex(ValueError, f"{stage}-1-stdout"):
                    self.measure(harness, on_verified_stdout=verified.append)
                self.assertEqual(self.export.exists(), stage == "after")
                self.assertEqual([path.name for path in verified],
                                 ["hyperfine-before-1.stdout", "hyperfine-before-2.stdout"]
                                 if stage == "after" else [])
                self.assertEqual((self.root / (harness.fail_at + ".stdout")).read_bytes(), b"unexpected\n")

    @patch("cli.platform.system", return_value="Linux")
    def test_rejects_invalid_export_fields(self, _system):
        for field, invalid, message in (
            ("name", LABELS[1], "command group"),
            ("command", "/different-tool --flags", "unexpected Hyperfine command for"),
            ("environment", {}, "unexpected Hyperfine environment"),
            ("measurements", [], "sample count"),
            ("time_wall_clock", {"value": float("nan"), "unit": "second"}, "number"),
            ("time_wall_clock", {"value": 0, "unit": "second"}, "positive wall time"),
            ("memory_peak_resident", {"value": 0, "unit": "byte"}, "positive command peak RSS"),
            ("memory_peak_resident", {"value": 0.5, "unit": "byte"}, "fractional"),
            ("memory_peak_resident", {"value": 4096, "unit": "kilobyte"}, "metric or unit"),
            ("exit_code", True, "exit status"),
        ):
            with self.subTest(field=field, invalid=invalid):
                data = self.data()
                first = data["results"][0]
                target = first if field in first else first["measurements"][0]
                target[field] = invalid
                harness = self.capture(b"hyperfine 2.0.0\n", data)
                with self.assertRaisesRegex(ValueError, message):
                    self.measure(harness)
                self.export.unlink()

    def test_never_resolves_an_implicit_tool_or_overwrites_existing_output(self):
        harness = self.capture(b"hyperfine 2.0.0\n", None)
        with self.assertRaisesRegex(ValueError, "absolute path"):
            measure(harness, Path("hyperfine"), self.pairs, exact_stdout(EXPECTED), output=self.export,
                    runs=2, warmup=1, timeout=5)
        self.export.write_bytes(b"keep me")
        with self.assertRaisesRegex(ValueError, "fresh file"):
            self.measure(harness)
        self.assertEqual(self.export.read_bytes(), b"keep me")
        self.assertEqual(harness.calls, [])

    def test_rejects_versions_without_per_command_environments(self):
        harness = self.capture(b"hyperfine 1.21.0\n", None)
        with self.assertRaisesRegex(ValueError, "Hyperfine 2.x"):
            self.measure(harness)
        self.assertFalse(self.export.exists())

    def test_rejects_input_outside_the_harness(self):
        harness = self.capture(b"hyperfine 2.0.0\n", None)
        with self.assertRaisesRegex(ValueError, "regular file under the harness output"):
            self.measure(harness, stdin=Path(__file__).resolve())
        self.assertEqual(harness.calls, [])


if __name__ == "__main__":
    unittest.main()
