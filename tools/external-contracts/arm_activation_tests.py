"""Exercise the Linux listener witness and the frozen activation verifier."""

from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS), str(TOOLS / "reference")]

from arm_activation import unix_listener_inode
from arm_activation_evidence import require_inheritance
from arm_daemons import write_config
from arm_lifecycle_evidence import check_configuration


class ActivationEvidence(unittest.TestCase):
    def test_listener_witness_excludes_accepted_and_datagram_sockets_at_same_path(self):
        path = "/tmp/a socket"
        table = (b"Num RefCount Protocol Flags Type St Inode Path\n"
                 b"00000000: 00000003 00000000 00000000 0001 03 111 /tmp/a socket\n"
                 b"00000000: 00000003 00000000 00010000 0002 01 222 /tmp/a socket\n"
                 b"00000000: 00000003 00000000 00010000 0001 01 333 /tmp/a socket\n"
                 b"00000000: 00000003 00000000 00010000 0001 01 444 /tmp/a socket extra\n")
        self.assertEqual(unix_listener_inode(table, path), 333)
        self.assertIsNone(unix_listener_inode(table, "/tmp/other"))
        with self.assertRaisesRegex(ValueError, "multiple Linux listeners"):
            unix_listener_inode(table + table.splitlines(keepends=True)[3], path)

    def test_evidence_requires_dormancy_and_the_original_listening_inode(self):
        dormant = {"pid": 16, "inode": 42, "fds": [8], "children": []}
        child = {"parent": 16, "uid": 1000, "inode": 42, "fds": [3]}
        require_inheritance(dormant, child, 16, 1000)
        for before, after in (({"children": [17]}, {}), ({}, {"parent": 17}), ({}, {"inode": 43}),
                              ({}, {"uid": 0}), ({}, {"fds": []})):
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                require_inheritance(dormant | before, child | after, 16, 1000)

    def test_explicit_start_configuration_does_not_qualify_as_activation(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "arm.conf"
            runtime, daemon = Path("/tmp/gn-arm-fixture"), "/bin/gnunet-service-statistics"
            write_config(config, runtime, daemon, None)
            with self.assertRaisesRegex(ValueError, "configuration does not isolate"):
                check_configuration(config.read_bytes(), runtime, config, daemon, None, on_demand=True)
            write_config(config, runtime, daemon, None, on_demand=True)
            check_configuration(config.read_bytes(), runtime, config, daemon, None, on_demand=True)
