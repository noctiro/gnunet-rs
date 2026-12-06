"""Check correlation and bounded observation at the DNS helper pipe boundary."""
from io import BytesIO
import unittest
from unittest.mock import Mock

from dns_daemons import FIRST_ID, observe_reply, query_frame, reply_id


REPLY = bytes.fromhex("005200d600000800 4500004a000000004011f663c0000235c000020a"
                      "0035ca4700363d1d 47008180000100010000000007696e7465726f7004746573740000010001"
                      "c00c000100010000003c0004c000022c")


class DnsHelperReply(unittest.TestCase):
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
