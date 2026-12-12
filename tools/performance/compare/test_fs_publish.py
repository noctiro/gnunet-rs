"""Check the FS publication topology and persisted block evidence."""

from hashlib import sha512
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fs_publish
from fs_publish import (ANONYMITY, BACKUP_RECORD, DATA, DATA_BLOCK_BYTES, INODE, MAC_BYTES,
                        PRIORITY, REPLICATION, backup_blocks, datastore_contract)
from daemon_compare.base32 import encode


def encode_hash(raw):
    return encode(raw).decode("ascii")


def record(kind, content, *, priority=PRIORITY, expiration=200):
    digest = sha512(content).digest()
    return (BACKUP_RECORD.pack(len(content), kind, priority, ANONYMITY, REPLICATION, expiration, digest) + content,
            digest)


class FsPublishTopologyTests(unittest.TestCase):
    def test_starts_and_reopens_only_required_datastore_actors(self):
        prefix = "GNUNET_PREFIX"
        for side, roles in (("c", ("statistics", "datastore")), ("rust", ("datastore",))):
            with self.subTest(side=side), TemporaryDirectory(dir="/tmp") as directory:
                root = Path(directory)
                actors = SimpleNamespace(
                    programs={"c_statistics": "/c-statistics", f"{side}_service": f"/{side}-datastore",
                              f"{side}_publish": f"/{side}-publish", "c_client": "/c-client"},
                    reference=SimpleNamespace(environment={prefix: "/reference"}))
                args = SimpleNamespace(timeout=10, sample_interval=.05, idle_seconds=.1)
                source = fs_publish.Source.create(root / "input", 1)
                ciphertext, key = record(DATA, b"a" * (1 + MAC_BYTES), expiration=(1 << 64) - 1)
                uri = f"gnunet://fs/chk/{source.single_block_key.decode('ascii')}.{encode_hash(key)}.1"
                stdout = root / "stdout"
                stdout.write_text(f"Publishing `{source.path}' done.\nURI is `{uri}'.\n", encoding="ascii")
                events, report = [], {}
                wal = root / "records.db-wal"

                def start(label, argv, *, env, cwd):
                    self.assertEqual(cwd, root)
                    role = label.removesuffix("-restarted")
                    support = role == "statistics"
                    self.assertEqual(argv[0], "/c-statistics" if support else f"/{side}-datastore")
                    self.assertEqual(env.get(prefix), "/reference" if side == "c" or support else None)
                    if label == "datastore":
                        (root / "records.db").write_bytes(datastore_contract.SQLITE_MAGIC)
                    if label == "datastore-restarted" and side == "c":
                        wal.unlink()
                    events.append(("start", label))
                    return {"row": {"name": label}, "process": object()}

                def ready(owner, endpoint, **_):
                    events.append(("ready", owner["row"]["name"], endpoint.name))

                def dump(_label, argv, *, env, **_):
                    self.assertEqual(argv[0], "/c-client")
                    self.assertEqual(env.get(prefix), "/reference")
                    argv[-1].write_bytes(datastore_contract.BACKUP_MAGIC + ciphertext)

                def finish(owner, **_):
                    label = owner["row"]["name"]
                    if label == "datastore" and side == "c":
                        wal.write_bytes(b"remaining WAL")
                    events.append(("stop", label))

                with (patch.object(fs_publish, "Harness") as harness_type,
                      patch.object(fs_publish, "GroupSampler"),
                      patch.object(fs_publish, "connect"), patch.object(fs_publish, "verify_empty"),
                      patch.object(fs_publish, "measure_command",
                                   return_value=(SimpleNamespace(stdout=stdout), {"elapsed_ns": 1000}))):
                    harness = harness_type.return_value.__enter__.return_value
                    harness.start.side_effect = start
                    harness.ready.side_effect = ready
                    harness.finish.side_effect = finish
                    harness.command_logs.side_effect = dump
                    harness.check.side_effect = lambda name, result: self.assertTrue(result, name)
                    fs_publish.backend(root / "output", root, report, actors, source, side, args)

                expected = []
                for suffix in ("", "-restarted"):
                    for role in roles:
                        expected.extend((("start", role + suffix), ("ready", role + suffix, role + ".sock")))
                    expected.extend(("stop", role + suffix) for role in reversed(roles))
                self.assertEqual(events, expected)
                self.assertEqual(report["chk_uri"], uri)
                self.assertEqual(report["stored_blocks"][0]["sha512"], key.hex())
                footprint = report["sqlite_footprint"]["final_stop"]
                expected_files = {"database", "wal"} if side == "c" else {"database"}
                self.assertEqual(set(footprint["files"]), expected_files)
                self.assertEqual(footprint["sqlite_logical_bytes"],
                                 len(datastore_contract.SQLITE_MAGIC) + (len(b"remaining WAL") if side == "c" else 0))
                self.assertFalse(wal.exists())


class FsPublishBackupTests(unittest.TestCase):
    def setUp(self):
        self.size = DATA_BLOCK_BYTES + 1
        self.inode, self.root = record(INODE, b"i" * (256 + MAC_BYTES))
        self.leaf, self.leaf_key = record(DATA, b"a" * (DATA_BLOCK_BYTES + MAC_BYTES))
        self.last, self.last_key = record(DATA, b"b" * (1 + MAC_BYTES))
        self.uri = self.chk(self.root)

    def chk(self, root):
        return f"gnunet://fs/chk/{encode_hash(bytes(64))}.{encode_hash(root)}.{self.size}"

    def backup(self, *rows, uri=None):
        stream = BytesIO(datastore_contract.BACKUP_MAGIC + b"".join(rows))
        return backup_blocks(stream, uri or self.uri, self.size, 100)

    def test_checks_all_leaves_and_root_independent_of_uid_order(self):
        blocks = self.backup(self.inode, self.leaf, self.last)
        self.assertEqual(blocks, self.backup(self.last, self.inode, self.leaf))
        self.assertEqual({row["sha512"] for row in blocks},
                         {key.hex() for key in (self.root, self.leaf_key, self.last_key)})

    def test_single_data_block_is_its_own_root(self):
        self.size = 1
        self.assertEqual(self.backup(self.last, uri=self.chk(self.last_key)),
                         [{"type": DATA, "bytes": 1 + MAC_BYTES, "sha512": self.last_key.hex()}])

    def test_rejects_missing_or_extra_rows(self):
        with self.assertRaisesRegex(ValueError, "missing FS content records"):
            self.backup(self.inode, self.leaf)
        with self.assertRaisesRegex(ValueError, "extra DATASTORE"):
            self.backup(self.inode, self.leaf, self.last, self.last)

    def test_rejects_matching_size_but_tampered_data(self):
        with self.assertRaisesRegex(ValueError, "ciphertext hash"):
            self.backup(self.inode, self.leaf[:-1] + b"z", self.last)

    def test_rejects_chunk_outside_published_root(self):
        with self.assertRaisesRegex(ValueError, "missing the published CHK root"):
            self.backup(self.inode, self.leaf, self.last, uri=self.chk(self.leaf_key))

    def test_rejects_wrong_metadata(self):
        changed, _ = record(DATA, b"b" * (1 + MAC_BYTES), priority=PRIORITY + 1)
        with self.assertRaisesRegex(ValueError, "requested publication metadata"):
            self.backup(self.inode, self.leaf, changed)
