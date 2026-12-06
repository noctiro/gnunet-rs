"""Exercise exact bilateral DV CORE observations without launching the probes."""
import base64
import unittest

from daemon_compare.core_peer_contract import ProbeCapture, validate_dv_receives
from daemon_compare.base32 import GNUNET_BASE32, RFC4648_BASE32


PEERS = {role: base64.b32encode(bytes([value]) * 32).rstrip(b"=")
         .translate(bytes.maketrans(RFC4648_BASE32, GNUNET_BASE32)).decode("ascii")
         for value, role in enumerate("abc", start=1)}


def transcript(role, remote_first=False):
    local, remote, middle = PEERS[role], PEERS["c" if role == "a" else "a"], PEERS["b"]
    handoff = f"PEER_MQ_HANDOFF peer={remote} bytes=16 assurance=core-client-queue-only"
    receive = f"RECEIVE peer={remote} bytes=16 matched=yes"
    events = [receive, handoff] if remote_first else [handoff, receive]
    return [f"OPEN role={role}", f"MIDDLE_INTEREST peer={middle} admission=local-only",
            f"INITIALIZED peer={local} matched=yes", f"TARGET peer={remote}", *events,
            "END passed=yes peer_mq_handoff=yes received=yes reason=complete"]


def capture(owner, lines, code=0):
    return ProbeCapture(owner, code, bytearray(("\n".join(lines) + "\n").encode("ascii")))


class CorePeerContract(unittest.TestCase):
    def setUp(self):
        self.captures = {"a": capture(1, transcript("a")), "c": capture(2, transcript("c"))}

    def check_a(self, lines):
        return validate_dv_receives(PEERS, self.captures | {"a": capture(1, lines)})

    def test_accepts_both_receive_orders_and_counts_diagnostics_separately(self):
        events = transcript("a", remote_first=True)
        events.insert(3, f"DISCONNECTED peer={PEERS['b']}")
        events.insert(-1, f"DUPLICATE_RECEIVE peer={PEERS['c']} bytes=16")
        a, c = self.check_a(events)
        self.assertEqual((a["local"], a["remote"], c["local"], c["remote"]),
                         (PEERS["a"], PEERS["c"], PEERS["c"], PEERS["a"]))
        self.assertTrue(a["exact_lines"][4].startswith("RECEIVE "))
        self.assertEqual(a["duplicate_receive_observations"], 1)
        self.assertEqual(a["middle_disconnect_observations"], 1)
        self.assertFalse(a["peer_mq_handoff_proves_core_ipc_write"])
        self.assertFalse(a["peer_mq_handoff_is_remote_ack"])

    def test_admission_and_summary_cannot_replace_each_exact_receive(self):
        events = transcript("a")
        with self.assertRaisesRegex(ValueError, "did not observe"):
            self.check_a(events[:5] + events[6:])
        for receive in (f"RECEIVE peer={PEERS['b']} bytes=16 matched=yes",
                        events[5].replace("matched=yes", "matched=no"),
                        events[5].replace("bytes=16", "bytes=15")):
            with self.subTest(receive=receive), self.assertRaisesRegex(ValueError, "unexpected"):
                self.check_a(events[:5] + [receive] + events[6:])
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.check_a(events[:6] + [events[5]] + events[6:])

    def test_refuses_delivery_activity_before_target_or_original_receive(self):
        events = transcript("a")
        for position in (4, 5):
            early = events[:]
            early.insert(3, early.pop(position))
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, "before the target"):
                self.check_a(early)
        diagnostic = f"DUPLICATE_RECEIVE peer={PEERS['c']} bytes=16"
        with self.assertRaisesRegex(ValueError, "premature"):
            self.check_a(events[:5] + [diagnostic] + events[5:])

    def test_requires_distinct_successful_original_owners_and_canonical_roster(self):
        with self.assertRaisesRegex(ValueError, "distinct endpoint"):
            validate_dv_receives(PEERS, self.captures | {"c": capture(1, transcript("c"))})
        with self.assertRaisesRegex(ValueError, "exit successfully"):
            validate_dv_receives(PEERS, self.captures | {"c": capture(2, transcript("c"), code=1)})
        with self.assertRaisesRegex(ValueError, "distinct original PILS"):
            validate_dv_receives(PEERS | {"c": PEERS["a"]}, self.captures)
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            validate_dv_receives(PEERS | {"a": PEERS["a"][:-1] + "1"}, self.captures)

    def test_refuses_truncated_or_altered_pipe_output(self):
        original = self.captures["a"]
        for observed in (original.stdout[:-1], original.stdout.replace(b"OPEN", b"O\rPEN")):
            captures = self.captures | {"a": ProbeCapture(1, 0, observed)}
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "incomplete"):
                validate_dv_receives(PEERS, captures)


if __name__ == "__main__":
    unittest.main()
