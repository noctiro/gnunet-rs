"""Control UDP socket attribution using bounded Linux table and descriptor fixtures."""

from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from daemon_compare import udp_sockets
from daemon_compare.udp_sockets import SocketOwner, match_sockets, udp_rows


HEADER = b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops\n"


def proc_address(address, byteorder):
    host, port = address
    raw = ip_address(host).packed
    return "".join(f"{int.from_bytes(raw[i:i + 4], byteorder):08X}"
                   for i in range(0, len(raw), 4)) + f":{port:04X}"


def row(local, remote, inode, *, byteorder="little", state="07"):
    return (f"  0: {proc_address(local, byteorder)} {proc_address(remote, byteorder)} {state} "
            f"00000000:00000000 00:00000000 00000000 1000 0 {inode} 2 0000000000000000 0\n").encode("ascii")


class TestUdpSocketOwnership(unittest.TestCase):
    def test_uniquely_matches_both_peers_in_each_family_and_byte_order(self):
        for family, host, wildcard in ((4, "127.0.0.1", "0.0.0.0"), (6, "::1", "::")):
            for byteorder in ("little", "big"):
                with self.subTest(family=family, byteorder=byteorder):
                    first, second, remote = (host, 30000), (host, 40000), (wildcard, 0)
                    table = (HEADER + row(first, remote, 101, byteorder=byteorder)
                             + row(second, remote, 102, byteorder=byteorder))
                    owners = {"sender": SocketOwner(10, first, frozenset({100, 101})),
                              "receiver": SocketOwner(11, second, frozenset({102, 103}))}
                    address = "127.0.0.1:30000" if family == 4 else "[::1]:30000"
                    matches = match_sockets(table, owners, family, byteorder=byteorder)
                    self.assertEqual(matches["sender"], {"pid": 10, "address": address, "inode": 101})
                    self.assertEqual(matches["receiver"]["inode"], 102)

    def test_requires_bound_unconnected_socket_and_original_owner(self):
        target, wildcard = ("127.0.0.1", 30001), ("0.0.0.0", 0)
        owners = {"peer": SocketOwner(10, target, frozenset({101}))}
        for table in (row(target, wildcard, 102), row(wildcard, wildcard, 101),
                      row(target, ("127.0.0.1", 30002), 101), row(target, wildcard, 101, state="01")):
            with self.subTest(table=table):
                self.assertIsNone(match_sockets(HEADER + table, owners, 4, byteorder="little"))

    def test_rejects_multiple_bound_sockets_and_shared_descriptors(self):
        first, second, wildcard = ("127.0.0.1", 30001), ("127.0.0.1", 30002), ("0.0.0.0", 0)
        table = HEADER + row(first, wildcard, 101) + row(second, wildcard, 102)
        owners = {"sender": SocketOwner(10, first, frozenset({101})),
                  "receiver": SocketOwner(11, second, frozenset({102}))}
        with self.assertRaisesRegex(ValueError, "multiple sockets"):
            match_sockets(table + row(first, wildcard, 103), owners, 4, byteorder="little")
        owners["receiver"] = owners["receiver"]._replace(inodes=frozenset({101, 102}))
        with self.assertRaisesRegex(ValueError, "multiple peer processes"):
            match_sockets(table, owners, 4, byteorder="little")
        owners["receiver"] = owners["receiver"]._replace(pid=10)
        with self.assertRaisesRegex(ValueError, "distinct processes and endpoints"):
            match_sockets(table, owners, 4, byteorder="little")

    def test_requires_inode_in_both_descriptor_sweeps_around_table_read(self):
        target = ("127.0.0.1", 30001)
        actor = SimpleNamespace(pid=10)
        with TemporaryDirectory() as scratch:
            table = Path(scratch) / "udp"
            table.write_bytes(HEADER + row(target, ("0.0.0.0", 0), 101, byteorder=udp_sockets.sys.byteorder))
            with (patch.dict(udp_sockets._TABLE, {4: table}),
                  patch.object(udp_sockets, "owned_socket_fds", side_effect=([(3, 101)], [(3, 102)])) as sweep):
                self.assertIsNone(udp_sockets.observe(4, {"peer": (actor, target)}))
        self.assertEqual([call.args for call in sweep.call_args_list], [(actor,), (actor,)])

    def test_capture_retains_raw_inputs_to_the_socket_attribution(self):
        target = ("::1", 30001)
        actor = SimpleNamespace(pid=10)
        raw = HEADER + row(target, ("::", 0), 101, byteorder=udp_sockets.sys.byteorder)
        before, after = [(3, 101), (4, 103)], [(3, 101), (4, 102)]
        with TemporaryDirectory() as scratch:
            table = Path(scratch) / "udp6"
            table.write_bytes(raw)
            with (patch.dict(udp_sockets._TABLE, {6: table}),
                  patch.object(udp_sockets, "owned_socket_fds", side_effect=(before, after))):
                observed = udp_sockets.capture(6, {"rust": (actor, target)})
        self.assertEqual(observed.bindings, {"rust": {"pid": 10, "address": "[::1]:30001", "inode": 101}})
        self.assertEqual((observed.table, observed.before, observed.after), (raw, {"rust": before}, {"rust": after}))

    def test_rejects_bad_family_width_and_oversized_tables(self):
        valid = row(("127.0.0.1", 30001), ("0.0.0.0", 0), 101)
        with self.assertRaisesRegex(ValueError, "invalid Linux UDP table row"):
            list(udp_rows(HEADER + valid, 6))
        with self.assertRaisesRegex(ValueError, "exceeded the observation bound"):
            list(udp_rows(HEADER + b"x" * udp_sockets.UDP_TABLE_BYTES, 4))


if __name__ == "__main__":
    unittest.main()
