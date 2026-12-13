from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from gns_local import (
    ACTORS, DELEGATED, LOCAL, RUST_TARGETS, TOOLS, arguments, delegated_plan, labels, local_plan, main,
    measure_clients,
)


class GnsLocalTests(unittest.TestCase):
    def test_build_uses_real_targets_and_scoped_features(self):
        for with_cli in (False, True):
            with (self.subTest(with_cli=with_cli), tempfile.TemporaryDirectory() as temporary,
                  patch("gns_local.build") as build):
                flags = ["--with-cli", "--jobs", "2"] if with_cli else []
                self.assertEqual(main(["build-actors", "--output", temporary, *flags]), 0)
                calls = {entry.args[0].output.stem: (entry.args[0], entry.kwargs["manifest"])
                         for entry in build.call_args_list}
                self.assertEqual(set(calls) - {"rust_client"}, set(ACTORS))
                self.assertEqual("rust_client" in calls, with_cli)
                for role, (options, manifest) in calls.items():
                    self.assertEqual(options.jobs, 2 if with_cli else None)
                    self.assertTrue((TOOLS.parent / manifest).is_file())
                    self.assertEqual(options.bin, RUST_TARGETS[role].program)
                self.assertIn("adapters/", calls["rust_helper"][1])
                self.assertEqual(calls["rust_namestore_cli"][0].features, ("namestore",))
                self.assertEqual(calls["rust_namestore"][0].features, ("sqlite",))

    def test_cli_pairs_share_the_backend_and_require_the_exact_address(self):
        args = SimpleNamespace(cli_runs=10, cli_warmup=3, timeout=90)
        inputs = SimpleNamespace(programs={"c_client": Path("/reference/bin/gnunet-gns"),
                                           "rust_client": Path("/rust/bin/gnunet-gns"),
                                           "hyperfine": Path("/timer/bin/hyperfine")},
                                 reference=SimpleNamespace(environment={"LD_LIBRARY_PATH": "/reference/lib"}))
        with tempfile.TemporaryDirectory() as temporary, patch("gns_local.measure") as measure:
            output = Path(temporary)
            harness = SimpleNamespace(output=output)
            service = output / "service.conf"
            results = {}
            cases = local_plan(labels(4)).cli_cases
            measure_clients(harness, inputs, args, service, "key", cases, ("rust", "c"), results)

            self.assertEqual(list(results), ["A", "AAAA"])
            for index, (call, (kind, value)) in enumerate(zip(
                measure.call_args_list, (("A", b"192.0.2.1\n"), ("AAAA", b"2001:db8::1\n")), strict=True,
            )):
                _, timer, pairs, accepts = call.args
                self.assertEqual(timer, inputs.programs["hyperfine"])
                self.assertEqual(list(pairs), ["rust", "c"])
                self.assertEqual(pairs["c"].environment, inputs.reference.environment)
                self.assertFalse(pairs["rust"].environment)
                c, rust = (pairs[side].argv for side in ("c", "rust"))
                self.assertEqual(c[0], str(inputs.programs["c_client"]))
                self.assertEqual(rust[0], str(inputs.programs["rust_client"]))
                self.assertEqual(c[1:], rust[1:])
                self.assertEqual(c[1:3], ("-c", str(service)))
                self.assertEqual(c[-4:], ("-u", f"bench-00{index}.key", "-t", kind))
                self.assertEqual(call.kwargs["output"], output / f"hyperfine-{kind.lower()}.json")
                stdout = output / "answer"
                stdout.write_bytes(value)
                self.assertTrue(all(check(stdout) for check in accepts.values()))
                stdout.write_bytes(b"|\rResolving... /\rResolving... " + value)
                self.assertTrue(accepts["c"](stdout))
                self.assertFalse(accepts["rust"](stdout))
                stdout.write_bytes(value + value)
                self.assertFalse(any(check(stdout) for check in accepts.values()))

    def test_delegated_profile_has_fixed_fixture_and_both_child_key_types(self):
        required = ["--reference", "reference.json", "--rust-build-dir", "build", "--output", "results"]
        default = arguments(required)
        self.assertEqual((default.profile, default.labels), (LOCAL, 16))
        delegated = arguments([*required, "--profile", DELEGATED])
        self.assertIsNone(delegated.labels)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            arguments([*required, "--profile", DELEGATED, "--labels", "16"])

        plan = delegated_plan()
        self.assertEqual(plan.profile, DELEGATED)
        self.assertEqual(tuple(plan.working_sets), ("pkey", "edkey", "mixed"))
        self.assertEqual(tuple(plan.cli_cases), ("PKEY", "EDKEY"))
        for case, address in plan.cli_cases.items():
            self.assertEqual(address.kind, "A")
            self.assertEqual(address.name, f"leaf.delegate-{case.lower()}".encode("ascii"))
            self.assertEqual(plan.working_sets[case.lower()], (address,))
        self.assertEqual(plan.working_sets["mixed"], tuple(plan.cli_cases.values()))


if __name__ == "__main__":
    unittest.main()
