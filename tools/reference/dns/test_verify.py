"""Controls for the Rust observations required by the DNS packet comparison."""
import unittest

from verify import WIRE_WITNESSES, rust_witnesses


class RustWitnesses(unittest.TestCase):
    def test_additional_package_tests_do_not_change_the_wire_contract(self):
        names = [*sorted(WIRE_WITNESSES), "new_package_test"]
        stdout = "\n".join(f"test {name} ... ok" for name in names)
        self.assertEqual(rust_witnesses(stdout), names)

    def test_unrelated_successes_cannot_substitute_for_a_wire_observation(self):
        unrelated = [f"test case_{i} ... ok" for i in range(20)]
        for required in WIRE_WITNESSES:
            passing = [f"test {name} ... ok" for name in WIRE_WITNESSES - {required}]
            for result in ("ignored", "FAILED", "missing"):
                with self.subTest(required=required, result=result):
                    lines = passing + unrelated
                    if result != "missing":
                        lines.append(f"test {required} ... {result}")
                    with self.assertRaisesRegex(ValueError, required):
                        rust_witnesses("\n".join(lines))


if __name__ == "__main__":
    unittest.main()
