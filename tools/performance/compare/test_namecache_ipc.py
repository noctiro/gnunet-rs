"""Check NAMECACHE benchmark addresses, replies and fixture lifetime without services."""

from hashlib import sha512
from pathlib import Path
from struct import pack, unpack
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import run
import namecache_ipc as ipc
from profiles import Preparation, namecache_cycle_workload, namecache_workload


EXPIRATION = 1_900_000_000_000_000
DERIVED_KEY = bytes(range(32))
QUERY = sha512(DERIVED_KEY).digest()


def block(*, expiration=EXPIRATION, value=b"1" * 16, key=DERIVED_KEY):
    return pack("!II32s64xQ", 112 + len(value), 65556, key, expiration) + value


BLOCK = block()
REPLACEMENT = block(expiration=EXPIRATION + 1, value=b"2" * 16)
OTHER_BLOCK = block(key=bytes(reversed(DERIVED_KEY)))


class Peer:
    def __init__(self, *, contents=BLOCK, expiration=EXPIRATION, failure=None):
        self.contents = contents
        self.expiration = expiration
        self.failure = failure
        self.pending = b""
        self.requests = []
        self.received = 0
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def shutdown(self, _):
        pass

    def settimeout(self, timeout):
        if timeout <= 0:
            raise AssertionError("nonpositive socket timeout")

    def sendall(self, request):
        size, kind, rid, query = unpack("!HHI64s", request)
        if self.pending or (size, kind, rid, query) != (72, 431, len(self.requests) + 1, QUERY):
            raise AssertionError("invalid or overlapping NAMECACHE lookup")
        self.requests.append(rid)
        kind = 433 if self.failure == "type" else 432
        size = 65535 if self.failure == "size" else 16 + len(self.contents)
        rid += self.failure == "rid"
        self.pending = pack("!HHIQ", size, kind, rid, self.expiration) + self.contents
        if self.failure == "truncated":
            self.pending = self.pending[:-1]

    def recv_into(self, target):
        width = min(len(target), len(self.pending), 11)
        target[:width] = self.pending[:width]
        self.pending = self.pending[width:]
        self.received += width
        return width


class CyclePeer(Peer):
    def __init__(self, fixture, *, failure=None):
        super().__init__(contents=fixture, failure=failure)
        self.query = sha512(fixture[8:40]).digest()
        self.present = False

    def sendall(self, request):
        size, kind, rid = unpack("!HHI", request[:8])
        offset = len(self.requests) % 4
        if (self.pending or size != len(request) or kind != (433, 431, 1850, 431)[offset]
                or rid != len(self.requests) + 1):
            raise AssertionError("invalid or overlapping NAMECACHE cycle request")
        self.requests.append(kind)
        if kind == 433:
            if self.present or request[8:] != bytes(8) + self.contents:
                raise AssertionError("CACHE did not submit the worker's signed block into its empty slot")
            self.present = True
            self.pending = pack("!HHIi", 12, 434, rid, int(self.failure != "cache-refused"))
        else:
            if request[8:] != self.query:
                raise AssertionError("NAMECACHE used another worker's key")
            if kind == 1850:
                if not self.present:
                    raise AssertionError("DELETE attempted after a missing record")
                self.present = False
                self.pending = pack("!HHIi", 12, 1851, rid + (self.failure == "delete-id"), 1)
            elif self.present or self.failure == "stale-after-delete":
                self.pending = pack("!HHIQ", 16 + len(self.contents), 432, rid, EXPIRATION) + self.contents
            else:
                self.pending = pack("!HHIQ", 16, 432, rid, 0)


class LookupTest(unittest.TestCase):
    def setUp(self):
        self.lookup = ipc.WarmLookup(BLOCK)
        self.deadline = time.monotonic() + 2

    def test_miss_and_hit_have_distinct_exact_envelopes(self):
        miss = Peer(contents=b"", expiration=0)
        self.lookup.verify_miss(miss, self.deadline)
        self.assertEqual(miss.received, 16)
        hit = Peer()
        self.lookup.verify_hit(hit, self.deadline)
        self.assertEqual(hit.received, 16 + len(BLOCK))
        with self.assertRaisesRegex(ValueError, "type or length"):
            self.lookup.verify_miss(Peer(), self.deadline)
        with self.assertRaisesRegex(ValueError, "type or length"):
            self.lookup.verify_hit(Peer(contents=b"", expiration=0), self.deadline)
        with self.assertRaisesRegex(ValueError, "expiration or block"):
            self.lookup.verify_miss(Peer(contents=b""), self.deadline)

    def test_rejects_wrong_metadata_changed_bytes_and_truncation(self):
        for peer, error, diagnostic in (
                (Peer(failure="type"), ValueError, "type or length"),
                (Peer(failure="size"), ValueError, "type or length"),
                (Peer(failure="rid"), ValueError, "request ID"),
                (Peer(expiration=EXPIRATION - 1), ValueError, "expiration or block"),
                (Peer(contents=REPLACEMENT), ValueError, "expiration or block"),
                (Peer(failure="truncated"), ConnectionError, "peer closed")):
            with self.subTest(peer=peer.__dict__), self.assertRaisesRegex(error, diagnostic):
                self.lookup.verify_hit(peer, self.deadline)
            if peer.failure in ("type", "size"):
                self.assertEqual(peer.received, 4)

    def test_workers_reuse_persistent_connections_and_count_verified_hits(self):
        peers = [Peer(), Peer()]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = self.lookup.exercise(Path("private.sock"), warmup=3, operations=7, concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual((report["warmup_completed"], report["operations_completed"], report["block_bytes"]),
                         (3, 7, len(BLOCK)))
        self.assertEqual([peer.requests for peer in peers], [list(range(1, 7)), list(range(1, 5))])
        self.assertTrue(all(peer.closed and not peer.pending for peer in peers))

    def test_rejects_unusable_fixture_before_a_worker_runs(self):
        for raw, diagnostic in ((b"x", "truncated GNS block"),
                                (block(expiration=0), "zero expiration"),
                                (block(value=b"x" * ipc.MAX_VALUE_SIZE), "value limit")):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                ipc.WarmLookup(raw)


class FixtureTest(unittest.TestCase):
    def test_preparation_reuses_the_signed_fixture_and_checks_its_lifetime(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            output.mkdir()
            harness = run.Harness(output, {})
            reference = SimpleNamespace(environment={"LD_LIBRARY_PATH": "/staged/lib"})
            inputs = SimpleNamespace(reference=reference, programs={"driver": root / "c-probe"})
            report = {}
            calls = []

            def observe(owner, name, argv, implementation, action, env, *, timeout):
                self.assertIs(owner, harness)
                self.assertEqual((implementation, timeout, env["LD_LIBRARY_PATH"]), ("c", 2, "/staged/lib"))
                self.assertEqual(argv[:2], [inputs.programs["driver"], "-c"])
                self.assertEqual(argv[3:5], ["--", action])
                self.assertIn("PORT = 0", argv[2].read_text())
                calls.append((name, action, tuple(argv[5:])))
                if action == "fixture":
                    argv[5].write_bytes(BLOCK)
                    argv[6].write_bytes(REPLACEMENT)

            fixture_paths = (output / "first.block", output / "replacement.block")
            seeds = [Peer(), Peer()]
            with (patch("profiles.namecache_contract.observe_client", side_effect=observe),
                  patch("profiles.connect", side_effect=seeds),
                  self.assertRaisesRegex(ValueError, "input changed"),
                  namecache_workload(Preparation(harness, inputs, root, report, 2)) as workload):
                self.assertEqual(calls, [("fixture", "fixture", fixture_paths)])
                for implementation in ("c", "rust"):
                    backend = root / implementation
                    backend.mkdir()
                    selected = run.PROFILES["namecache"].configure(backend)
                    workload.ready(Peer(contents=b"", expiration=0), time.monotonic() + 2)
                    workload.before_load(implementation, selected, {})
                self.assertEqual(calls[1:], [("c-seed", "seed", fixture_paths[:1]),
                                             ("rust-seed", "seed", fixture_paths[:1])])
                self.assertTrue(all(peer.closed and peer.requests == [1] for peer in seeds))
                self.assertEqual(report["namecache_fixture"]["timed_block"], fixture_paths[0].name)
                fixture_paths[0].write_bytes(REPLACEMENT)

    def test_cycle_prepares_distinct_signed_fixtures_once_with_no_seed(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            output.mkdir()
            harness = run.Harness(output, {})
            inputs = SimpleNamespace(reference=SimpleNamespace(environment={}), programs={"driver": root / "c-probe"})
            report = {"settings": {"concurrency": 2}}

            def observe(owner, name, argv, implementation, action, env, *, timeout):
                self.assertIs(owner, harness)
                self.assertEqual((name, implementation, action, timeout), ("cycle-fixture", "c", "cycle-fixture", 2))
                self.assertEqual(argv[:2], [inputs.programs["driver"], "-c"])
                self.assertEqual(argv[3:], ["--", "cycle-fixture", output / "namecache-blocks", "2"])
                for index, fixture in enumerate((BLOCK, OTHER_BLOCK)):
                    (argv[5] / f"cycle-{index}.block").write_bytes(fixture)

            with (patch("profiles.namecache_contract.observe_client", side_effect=observe) as generation,
                  self.assertRaisesRegex(ValueError, "input changed"),
                  namecache_cycle_workload(Preparation(harness, inputs, root, report, 2)) as workload):
                for _ in ("c", "rust"):
                    workload.ready(Peer(contents=b"", expiration=0), time.monotonic() + 2)
                self.assertIsNone(workload.before_load)
                generation.assert_called_once()
                self.assertEqual(report["namecache_fixture"]["maximum_live_keys"], 2)
                (output / "namecache-blocks/cycle-1.block").write_bytes(REPLACEMENT)


class CycleTest(unittest.TestCase):
    def test_workers_verify_cache_hit_delete_and_miss_with_distinct_keys(self):
        cycle = ipc.MutationCycle((BLOCK, OTHER_BLOCK))
        peers = [CyclePeer(BLOCK), CyclePeer(OTHER_BLOCK)]
        with patch.object(ipc, "connect", side_effect=peers) as connect:
            report = cycle.exercise(Path("private.sock"), warmup=3, operations=7, concurrency=2, timeout=2)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual((report["warmup_completed"], report["operations_completed"]), (3, 7))
        self.assertEqual([peer.requests for peer in peers], [[433, 431, 1850, 431] * cycles for cycles in (6, 4)])
        self.assertTrue(all(peer.closed and not peer.pending and not peer.present for peer in peers))

    def test_mutation_status_and_confirmed_absence_are_required(self):
        cycle = ipc.MutationCycle((BLOCK,))
        for rejected, diagnostic in (("cache-refused", "CACHE did not return success"),
                                     ("delete-id", "DELETE did not return success"),
                                     ("stale-after-delete", "unexpected response type or length")):
            peer = CyclePeer(BLOCK, failure=rejected)
            with (self.subTest(failure=rejected), patch.object(ipc, "connect", return_value=peer),
                  self.assertRaisesRegex(ValueError, diagnostic)):
                cycle.exercise(Path("private.sock"), warmup=0, operations=1, concurrency=1, timeout=2)

    def test_cycle_rejects_shared_keys_and_insufficient_fixtures(self):
        with self.assertRaisesRegex(ValueError, "distinct key"):
            ipc.MutationCycle((BLOCK, REPLACEMENT))
        cycle = ipc.MutationCycle((BLOCK,))
        with self.assertRaisesRegex(ValueError, "fewer signed blocks"):
            cycle.exercise(Path("private.sock"), warmup=0, operations=2, concurrency=2, timeout=2)


if __name__ == "__main__":
    unittest.main()
