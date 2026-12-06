"""Receipt checks for the signed DNS Proxy lab; no sockets are opened."""

import contextlib
import errno
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, call, patch

import site_local_tcp as probe


class QueryReceiptTests(unittest.TestCase):
    arguments = SimpleNamespace(
        address="fec0::53", marker=b"a", interface=None, port=53, scope=0, timeout=15,
    )

    @staticmethod
    def socket(binding=0):
        native = MagicMock()
        native.__enter__.return_value.getsockopt.return_value = binding.to_bytes(4, sys.byteorder)
        return native

    def test_native_timeout_is_distinct_from_local_deadline(self):
        for error, kind, code in (
            (OSError(errno.ETIMEDOUT, "native socket timeout"), "os_timeout", errno.ETIMEDOUT),
            (TimeoutError("client deadline"), "timeout", None),
            (OSError(errno.ECONNRESET, "connection reset"), "os_error", errno.ECONNRESET),
        ):
            with self.subTest(kind=kind):
                output = io.StringIO()
                with (patch.object(probe.socket, "socket", return_value=self.socket()),
                      patch.object(probe, "read_message", side_effect=error),
                      contextlib.redirect_stdout(output)):
                    self.assertEqual(probe.query(self.arguments), 1)
                _, result = map(json.loads, output.getvalue().splitlines())
                self.assertEqual((result["stage"], result["kind"], result["errno"]),
                                 ("read", kind, code))

    def test_matching_answer_requires_a_graceful_end(self):
        request = probe.make_query(42, "0123456789abcdef")
        _, answer = probe.make_answer(request, self.arguments.marker)
        for tail, expected in ((b"", 0), (b"x", 1)):
            with self.subTest(tail=tail):
                native = self.socket()
                stream = native.__enter__.return_value
                stream.recv.return_value = tail
                output = io.StringIO()
                with (patch.object(probe.socket, "socket", return_value=native),
                      patch.object(probe.secrets, "token_hex", return_value="0123456789abcdef"),
                      patch.object(probe.secrets, "randbits", return_value=42),
                      patch.object(probe, "read_message", return_value=answer) as read,
                      contextlib.redirect_stdout(output)):
                    self.assertEqual(probe.query(self.arguments), expected)
                read.assert_called_once()
                stream.assert_has_calls([
                    call.sendall(probe.TCP_LENGTH.pack(len(request)) + request),
                    call.shutdown(probe.socket.SHUT_WR),
                ])
                stream.recv.assert_called_once_with(1)

    def test_receipt_keeps_the_checked_binding_and_conflicting_scope(self):
        arguments = SimpleNamespace(**vars(self.arguments) | {"interface": "en0", "scope": 8})
        native = self.socket(binding=7)
        stream = native.__enter__.return_value
        stream.connect.side_effect = OSError(errno.ENETUNREACH, "native connect failure")
        output = io.StringIO()
        with (patch.object(probe.sys, "platform", "darwin"),
              patch.object(probe.socket, "socket", return_value=native),
              patch.object(probe.socket, "if_nametoindex", return_value=7),
              contextlib.redirect_stdout(output)):
            self.assertEqual(probe.query(arguments), 1)
        stream.connect.assert_called_once_with((arguments.address, 53, 0, 8))
        for row in map(json.loads, output.getvalue().splitlines()):
            self.assertEqual((row["binding"], row["scope"]), (7, 8))


class ForwardFailureTests(unittest.TestCase):
    token = "0123456789abcdef"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.client = self.root / "client"
        self.client.write_text(json.dumps({
            "event": "failed", "token": self.token, "stage": "read",
            "kind": "os_error", "errno": 54, "binding": 0, "scope": 8,
        }), encoding="utf-8")
        self.record("a", "accept", "question")
        self.record("b")

    def record(self, site, *events, token=None):
        with (self.root / site).open("w", encoding="utf-8") as out:
            for name in events:
                row = {"event": name, "marker": site, "peer": ["fec0::1", 4321, 0, 0]}
                if name != "accept":
                    row["token"] = token or self.token
                print(json.dumps(row), file=out)

    def verify(self, *sites, expected=("--expect-forward-failure", "a"), provider=()):
        arguments = ["site_local_tcp.py", "verify", str(self.client), *expected, *provider]
        for site in sites:
            arguments.extend(("--responder", site, str(self.root / site)))
        output = io.StringIO()
        with patch.object(sys, "argv", arguments), contextlib.redirect_stdout(output):
            code = probe.main()
        return code, json.loads(output.getvalue())

    def test_question_on_selected_site_and_no_connection_on_other_site(self):
        for terminal in ((), ("answer",), ("refused",)):
            with self.subTest(terminal=terminal):
                self.record("a", "accept", "question", *terminal)
                code, receipt = self.verify("a", "b")
                self.assertEqual(code, 0, receipt)
                self.assertEqual(receipt["outcome"], "forward_failure")
                self.assertEqual(receipt["token"], self.token)

    def test_ios_os_timeout_is_distinct_from_local_deadline(self):
        for result, expected in [
            ("stage=read kind=os_timeout errno=60 operation=recv", 0),
            ("stage=read kind=timeout errno=60 operation=recv", 1),
            ("stage=read kind=os_timeout operation=recv", 1),
            ("stage=read kind=timeout", 1),
            ("stage=read kind=eof", 1),
            ("stage=read kind=os_error errno=9 operation=poll", 1),
            ("stage=connect kind=os_error errno=61 operation=connect", 1),
        ]:
            with self.subTest(result=result):
                self.client.write_text(f"GNUNET_SITE_TCP {self.token} failed {result}\n", encoding="utf-8")
                code, receipt = self.verify("a", "b")
                self.assertEqual(code, expected, receipt)

    def test_both_sites_and_original_question_are_required(self):
        self.assertNotEqual(self.verify("a")[0], 0)
        self.record("b", "accept")
        self.assertNotEqual(self.verify("a", "b")[0], 0)
        self.record("b")
        self.record("a", "accept")
        self.assertNotEqual(self.verify("a", "b")[0], 0)
        self.record("a", "accept", "question", token="fedcba9876543210")
        self.assertNotEqual(self.verify("a", "b")[0], 0)

    def test_single_site_refusal_and_success_still_report_only_that_site(self):
        code, receipt = self.verify("b", expected=("--expect-refusal",))
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["responders"], ["b"])
        self.record("a", "accept", "question", "answer")
        self.client.write_text(
            json.dumps({"event": "matched", "token": self.token, "marker": "a"}), encoding="utf-8"
        )
        code, receipt = self.verify("a", expected=("--expect-marker", "a"))
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["responders"], ["a"])

    def test_successful_dual_site_qualification_requires_the_matching_provider(self):
        self.record("a", "accept", "question", "answer")
        self.client.write_text(
            json.dumps({"event": "matched", "token": self.token, "marker": "a",
                        "binding": 7, "scope": 8}), encoding="utf-8",
        )
        path = self.root / "provider"
        options = ("--provider", str(path), "--expect-route", "7", "application_before_open",
                   "--expect-client-binding", "7", "--expect-client-scope", "8")
        expected = ("--expect-marker", "a")
        question = probe.make_query(1, self.token)
        _, answer = probe.make_answer(question, b"a")
        relay = (
            f"DEBUG GNUNET_SITE_TCP_RELAY flow=23 interface=7 source=application_before_open "
            f"status=completed error=none sent={len(question) + 2} received={len(answer) + 2}\n"
        )
        for log in (
            "",
            relay.replace("interface=7", "interface=8"),
            relay.replace("application_before_open", "configured_default"),
            relay.replace(f"received={len(answer) + 2}", "received=0"),
            relay * 2,
        ):
            with self.subTest(log=log):
                path.write_text(log, encoding="utf-8")
                self.assertNotEqual(self.verify("a", "b", expected=expected, provider=options)[0], 0)
        path.write_text(relay, encoding="utf-8")
        code, receipt = self.verify("a", "b", expected=expected, provider=options)
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["event"], "qualification_evidence_matched")
        self.assertEqual(receipt["provider_flow"], 23)
        self.assertEqual((receipt["client_binding"], receipt["client_scope"]), (7, 8))

        for fields, status in (("binding=7 scope=8", 0), ("binding=8 scope=8", 1),
                               ("binding=7 scope=7", 1), ("scope=8", 1)):
            with self.subTest(ios=fields):
                self.client.write_text(
                    f"GNUNET_SITE_TCP {self.token} matched {fields}\n", encoding="utf-8",
                )
                code, receipt = self.verify("a", "b", expected=expected, provider=options)
                self.assertEqual(code, status, receipt)
        self.assertNotEqual(self.verify("a", "b", expected=expected, provider=options[:-4])[0], 0)

    def test_failure_qualification_distinguishes_refusal_from_forwarding(self):
        path = self.root / "provider"
        sent = len(probe.make_query(0, self.token)) + probe.TCP_LENGTH.size
        path.write_text("GNUNET_SITE_TCP_RELAY flow=2 interface=8 source=address_scope "
                        f"status=failed error=timed_out sent={sent} received=0\n", encoding="utf-8")
        options = ("--provider", str(path), "--expect-provider-error", "timed_out")
        route = ("--expect-route", "8", "address_scope",
                 "--expect-client-binding", "0", "--expect-client-scope", "8")
        code, receipt = self.verify("a", "b", provider=(*options, *route))
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["outcome"], "forward_failure")
        self.record("a")
        expected = ("--expect-refusal",)
        unbound = ("--expect-client-binding", "0", "--expect-client-scope", "8")
        self.assertNotEqual(self.verify("a", "b", expected=expected, provider=(*options, *unbound))[0], 0)
        path.write_text("GNUNET_SITE_TCP_RELAY flow=2 interface=0 source=none "
                        "status=failed error=unsupported sent=0 received=0\n", encoding="utf-8")
        refusal = ("--provider", str(path), "--expect-provider-error", "unsupported", *unbound)
        code, receipt = self.verify("a", "b", expected=expected, provider=refusal)
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["outcome"], "refusal")


if __name__ == "__main__":
    unittest.main()
