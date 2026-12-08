"""Check correlation and bounded observation at the DNS helper pipe boundary."""
from io import BytesIO
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from dns_daemons import FIRST_ID, HELPER_SOURCE, observe_reply, query_frame, reply_id


REPLY = bytes.fromhex("005200d600000800 4500004a000000004011f663c0000235c000020a"
                      "0035ca4700363d1d 47008180000100010000000007696e7465726f7004746573740000010001"
                      "c00c000100010000003c0004c000022c")


class DnsHelperReply(unittest.TestCase):
    def test_bridge_retires_on_signal_and_on_pipe_closure(self):
        for stop in ("signal", "pipes", "pipes then signal"):
            with self.subTest(stop=stop), TemporaryDirectory(prefix="gn-dns-", dir="/tmp") as directory:
                runtime = Path(directory)
                helper = runtime / "helper"
                shutil.copyfile(HELPER_SOURCE, helper)
                with socket.socket(socket.AF_UNIX) as listener:
                    listener.bind(str(runtime / "helper.sock"))
                    listener.listen(1)
                    listener.settimeout(5)
                    with subprocess.Popen([sys.executable, helper, *["unused"] * 5, "1"],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                        try:
                            peer, _ = listener.accept()
                            with peer:
                                if stop != "signal":
                                    child.stdin.close()
                                    child.stdout.close()
                                if stop != "pipes":
                                    child.terminate()
                                self.assertEqual(child.wait(timeout=5), 0)
                                peer.settimeout(5)
                                self.assertEqual(peer.recv(1), b"")
                        finally:
                            if child.poll() is None:
                                child.kill()

    def test_requires_an_emitted_id_reversed_tuple_and_complete_positive_reply(self):
        self.assertEqual(reply_id(REPLY, 1), FIRST_ID)
        with self.assertRaisesRegex(ValueError, "does not match an injected query"):
            reply_id(REPLY, 0)
        for packet in (REPLY[:-1], REPLY + b"\x00", REPLY[:20] + b"\xff" + REPLY[21:], REPLY[:-1] + b"\x01"):
            with self.subTest(packet=packet.hex()), self.assertRaises(ValueError):
                reply_id(packet, 1)

    def test_preserves_a_partial_reply_across_a_registration_retry(self):
        peer = Mock()
        peer.recv.side_effect = [REPLY[:9], TimeoutError, REPLY[9:]]
        client = Mock()
        client.poll.return_value = None
        transmitted = BytesIO()
        tries, packet = observe_reply(peer, transmitted, client)
        self.assertEqual(tries, 2)
        self.assertEqual(transmitted.getvalue(), query_frame(FIRST_ID) + query_frame(FIRST_ID + 1))
        self.assertEqual(reply_id(packet, tries), FIRST_ID)
