"""Check the device console contract for a node restart."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lifecycle import validate_receipt, verify_device_restart


def listening_inventory(tcp=1234, udp=5678, udp6=4321):
    return [
        {"transport": "tcp", "address": "127.0.0.1", "port": tcp},
        {"transport": "udp", "address": "127.0.0.1", "port": udp},
        {"transport": "udp", "address": "::1", "port": udp6, "scopeID": 0, "flowInfo": 0},
    ]


class DeviceLifecycle(unittest.TestCase):
    def test_two_distinct_successful_launches_must_report_the_same_identity(self):
        with TemporaryDirectory() as directory:
            first, second = (Path(directory) / name for name in ("first.log", "second.log"))
            first_token, second_token, peer = "1" * 32, "2" * 32, "a" * 64

            def launch(log, token, identity, **overrides):
                receipt = {
                    "token": token, "ok": True, "peer": identity, "listeners": listening_inventory(),
                }
                receipt.update(overrides)
                log.write_text("Launched app\nGNUNET_NODE_LIFECYCLE " + json.dumps(receipt) + "\n", encoding="utf-8")

            launch(first, first_token, peer)
            launch(second, second_token, peer, listeners=listening_inventory(tcp=5243))
            self.assertEqual(verify_device_restart(first, first_token, second, second_token), peer)

            for token, identity, fields, error, expected in [
                (first_token, peer, {}, ValueError, "unexpected token"),
                (second_token, "b" * 64, {}, ValueError, "changed"),
                (second_token, peer, {"ok": False, "error": "stop failed"}, RuntimeError, "stop failed"),
            ]:
                with self.subTest(expected=expected), self.assertRaisesRegex(error, expected):
                    launch(second, token, identity, **fields)
                    verify_device_restart(first, first_token, second, second_token)

            with self.assertRaisesRegex(ValueError, "distinct"):
                verify_device_restart(first, first_token, first, first_token)

    def test_complete_listener_inventory_is_checked(self):
        token, peer = "1" * 32, "a" * 64
        listeners = listening_inventory()

        def validate(entries, *, outbound=False):
            return validate_receipt(json.dumps({"token": token, "ok": True, "peer": peer, "listeners": entries}),
                                    token, outbound=outbound)

        self.assertEqual(validate(list(reversed(listeners))), peer)
        self.assertEqual(validate([], outbound=True), peer)
        with self.assertRaisesRegex(ValueError, "unexpected listener inventory"):
            validate(listeners[:2])
        for changed, message in (
            (listeners[0], "unexpected listener address or transport"),
            ({**listeners[2], "address": "::"}, "unexpected listener address or transport"),
            ({**listeners[2], "port": 0}, "invalid listener port"),
            ({**listeners[2], "scopeID": 2}, "unexpected IPv6 listener context"),
            ({**listeners[2], "flowInfo": True}, "unexpected IPv6 listener context"),
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, message):
                validate([*listeners[:2], changed])


if __name__ == "__main__":
    unittest.main()
