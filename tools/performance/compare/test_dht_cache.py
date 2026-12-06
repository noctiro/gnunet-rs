"""Check execution gates and report admission with a child process."""
from base64 import b32decode
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

import dht_cache
from daemon_compare.processes import Harness
from daemon_compare.dht_contract import ALPHABET, C_IPV4_PORT, CacheMode, configuration


PROBE = """\
import os
import sys

key, payload, operations, warmup, window, timeout, fd, workload = sys.argv[1:]
assert len(bytes.fromhex(key)) == 64 and int(warmup) > 0
assert workload == EXPECTED_WORKLOAD
print('WARM', flush=True)
assert os.read(int(fd), 3) == b'GO\\n'
print(f'DONE operations={operations} elapsed_ns=10000 p50_ns=100 p95_ns=200 '
      f'p99_ns=300 payload_bytes={len(bytes.fromhex(payload))} window={window} driver_cpu_ns=40')
"""


class CacheProbeTest(unittest.TestCase):
    def measure(self, script, workload=dht_cache.Workload.GET):
        with TemporaryDirectory() as directory:
            output = Path(directory)
            probe = output / "probe.py"
            probe.write_text(f"EXPECTED_WORKLOAD = {workload.value!r}\n" + script, encoding="utf-8")
            inputs = SimpleNamespace(programs={"driver": Path(sys.executable)},
                                     reference=SimpleNamespace(environment={}))
            args = SimpleNamespace(operations=12, timeout=5, warmup=1, workload=workload)
            label = "dht-cache-window-4" if workload is dht_cache.Workload.GET else "dht-put-get-window-4"
            sampler = Mock()
            sampler.end.return_value = {"total": {"rss_current_bytes": 4096}}
            with Harness(output, {}) as harness:
                result = dht_cache.measure(harness, sampler, inputs, probe, bytes(range(64)),
                                           b"a" * 32, args, 4)
                self.assertEqual(harness.checks[-1]["name"], f"{label}-normal-exit")
            sampler.begin.assert_called_once_with(label)
            sampler.end.assert_called_once_with(endpoint_pss=True)
            return result

    def test_reads_final_result_even_if_driver_has_already_exited(self):
        result = self.measure(PROBE)
        self.assertEqual(result["operations"], 12)
        self.assertEqual(result["operations_per_second"], 1_200_000)
        self.assertEqual(result["resources"]["total"]["rss_current_bytes"], 4096)

    def test_rejects_done_when_driver_later_fails(self):
        with self.assertRaisesRegex(ValueError, "normal-exit"):
            self.measure(PROBE + "raise SystemExit(1)\n")

    def test_put_get_counts_verified_readback_once(self):
        result = self.measure(PROBE, dht_cache.Workload.PUT_GET)
        self.assertEqual(result["operations"], 12)
        self.assertEqual(result["verified_payload_bytes_per_second"], 1_200_000 * 32)
        with self.assertRaisesRegex(ValueError, "inconsistent work"):
            self.measure(PROBE.replace("{operations}", "{int(operations) - 1}"), dht_cache.Workload.PUT_GET)

    def test_both_sqlite_modes_prefill_a_distinct_cache_working_set(self):
        from_gnunet = bytes.maketrans(ALPHABET, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        self.assertEqual(dht_cache.cache_pressure(CacheMode.HEAP), ())
        for mode in (CacheMode.MEMORY, CacheMode.TEMPORARY):
            with self.subTest(mode=mode):
                pressure = dht_cache.cache_pressure(mode)
                keys = {b32decode(block.key.encode("ascii").translate(from_gnunet) + b"=") for block in pressure}
                self.assertEqual(len(keys), len(pressure))
                self.assertTrue(all(len(key) == 64 for key in keys))
                size = sum(len(block.data) for block in pressure)
                self.assertGreater(size, 512 * 1024)
                self.assertLess(size, 4 * 1024 * 1024)


class WorkloadAdmissionTest(unittest.TestCase):
    REQUIRED = ("--reference", "reference.json", "--rust-service-build", "dht.json",
                "--rust-pils-build", "pils.json", "--output", "results")

    def test_default_get_preserves_existing_configuration(self):
        args = dht_cache.arguments(self.REQUIRED)
        self.assertIs(args.workload, dht_cache.Workload.GET)
        self.assertEqual(args.operations, 5000)
        self.assertIsNone(args.cache_records)
        self.assertNotIn("CACHE_RECORDS", configuration(Path("/tmp/probe"), C_IPV4_PORT, args.cache))

    def test_put_get_has_room_for_both_disjoint_corpora(self):
        args = dht_cache.arguments((*self.REQUIRED, "--workload", "put-get", "--operations", "76", "--warmup", "12"))
        self.assertEqual(args.cache_records, 176)
        config = configuration(Path("/tmp/probe"), C_IPV4_PORT, args.cache, cache_records=args.cache_records)
        self.assertIn("[dht-rust]\nIP_BIND = 127.0.0.1\nCACHE_RECORDS = 176\n", config)

    def test_rejects_put_get_with_oversized_corpus_or_sqlite(self):
        for flags, reason in ((["--operations", "385"], "must not exceed 512"),
                              (["--cache", "temporary"], "requires --cache heap")):
            with self.subTest(flags=flags), redirect_stderr(output := StringIO()), self.assertRaises(SystemExit):
                dht_cache.arguments((*self.REQUIRED, "--workload", "put-get", *flags))
            self.assertIn(reason, output.getvalue())


if __name__ == "__main__":
    unittest.main()
