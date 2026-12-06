"""Check that OpenHarmony device qualification admits only the frozen CI HAP."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID
from zipfile import ZipFile

from device_evidence import DEVICE_LOG, DEVICE_RECEIPT, device_receipt, hilog_name
from hap import ABILITY, BUNDLE, MODULE, PAGE_INFO, verify_haps
from provenance import (
    BYTECODE, CONSUMER_RECEIPT, abi_profile, new_consumer_receipt, sdk_profile, validate_consumer,
    write_receipt,
)
import run_device
import replay_device

REVISION = "1" * 40
SOURCE = "2" * 64


def digest(value):
    return hashlib.sha256(value).hexdigest()


class ConsumerProvenance(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.unsigned = self.root / "unsigned.hap"
        self.signed = self.root / "signed.hap"
        self.contents = {
            "module.json": json.dumps({
                "app": {"bundleName": BUNDLE},
                "module": {"name": MODULE, "mainElement": ABILITY},
            }),
            BYTECODE: b"consumer bytecode",
            **{name: name.encode() for name in abi_profile()},
        }
        self.make_hap(self.unsigned)
        self.make_hap(self.signed, signed=True)
        self.report = new_consumer_receipt(
            REVISION, sdk_profile(), SOURCE,
            {name: digest(self.contents[name]) for name in abi_profile()},
            digest(self.contents[BYTECODE]), self.unsigned,
        )
        self.receipt = self.root / CONSUMER_RECEIPT
        self.original = write_receipt(self.receipt, self.report)

    def make_hap(self, path, *, signed=False):
        with ZipFile(path, "w") as archive:
            for name, data in self.contents.items():
                archive.writestr(name, data)
            if signed:
                archive.writestr(PAGE_INFO, bytes(8))

    def validate(self, receipt_digest=None, revision=REVISION):
        with self.unsigned.open("rb") as stream:
            return validate_consumer(self.receipt, receipt_digest or self.original, revision, stream)

    def test_original_hap_and_signer_metadata_are_accepted(self):
        self.assertEqual(self.validate(), self.report)
        with self.unsigned.open("rb") as stream:
            signed = verify_haps(stream, self.signed, self.report)
        self.assertNotEqual(signed["sha256"], self.report["unsigned_hap"]["sha256"])
        self.contents[BYTECODE] = b"changed by signing"
        self.make_hap(self.signed, signed=True)
        with self.unsigned.open("rb") as stream:
            with self.assertRaisesRegex(ValueError, "Signing changed HAP entries"):
                verify_haps(stream, self.signed, self.report)

    def test_changed_revision_or_abi_does_not_qualify(self):
        with self.assertRaisesRegex(ValueError, "source checkout"):
            self.validate(revision="3" * 40)
        self.report["native_libraries"].pop(next(iter(abi_profile())))
        self.receipt.unlink()
        replaced = write_receipt(self.receipt, self.report)
        with self.assertRaisesRegex(ValueError, "CI consumer receipt does not match"):
            self.validate()
        with self.assertRaisesRegex(ValueError, "ABI digests"):
            self.validate(replaced)

    def test_another_unsigned_signed_pair_cannot_reach_device_io(self):
        # An internally consistent replacement pair is not the CI candidate.
        self.contents[BYTECODE] = b"a different candidate's bytecode"
        self.make_hap(self.unsigned)
        self.make_hap(self.signed, signed=True)
        output = self.root / "target/probe"
        output.mkdir(parents=True)
        argv = [
            "run_device.py", sys.executable, "test-device", str(self.unsigned), str(self.signed),
            str(output), "--consumer-receipt", str(self.receipt), "--receipt-sha256", self.original,
        ]
        with (patch.object(run_device, "ROOT", self.root),
              patch.object(run_device, "checkout_revision", return_value=REVISION),
              patch.object(run_device, "probe") as device,
              patch.object(run_device.signal, "signal"),
              patch.object(sys, "argv", argv)):
            with self.assertRaisesRegex(SystemExit, "Unsigned HAP does not match"):
                run_device.main()
        device.assert_not_called()
        self.assertFalse((output / "device.json").exists())

    def capture(self):
        self.evidence = self.root / "device"
        self.evidence.mkdir()
        list_bundles = ("shell", "bm", "dump", "-a")
        present = b"ID: 100:\r\n\torg.gnunet.consumer\r\n\tprivate.other.bundle\r\n"
        absent = b"ID: 100:\r\n\tprivate.other.bundle\r\n"
        commands = [
            (list_bundles, absent),
            (("install", "consumer.hap"), b"[Info]App install path:consumer.hap msg:install bundle successfully.\r\n"),
            (list_bundles, present),
            (("shell", "bm", "dump", "-n", BUNDLE),
             b'org.gnunet.consumer:\r\n{"applicationInfo":{"appProvisionType":"release"}}'),
        ]
        token_ids = [UUID(int=i) for i in range(1, 4)]
        for i, (token, profile) in enumerate(zip(token_ids, ("listening", "listening", "outbound-tcp")), 1):
            ports = "4096 4097 4098" if profile == "listening" else "0 0 0"
            query = ("shell", "hilog", "-T", "GnunetConsumer", "-e", token.hex, "-z", "8", "-v", "monotonic")
            commands.extend([
                (("shell", "aa", "start", "-a", ABILITY, "-b", BUNDLE, "-m", MODULE, "--ps", "gnunetProbe",
                  f"{token.hex}:{profile}"), b"start ability successfully."),
                (query, f"      1{i}.001   20{i}   301 I A00000/GnunetConsumer: GNUNET_LIFECYCLE "
                        f"{token.hex} OK {profile} {'a' * 64} {ports}\r\n".encode()),
                (("shell", "aa", "force-stop", BUNDLE), b"force stop process successfully.\r\n"),
            ])
        commands.extend([
            (list_bundles, present),
            (("uninstall", BUNDLE), b"[Info]App uninstall path:app msg:uninstall bundle successfully."),
            (list_bundles, absent),
        ])
        scripted = iter(commands)

        def hdc(argv, **_settings):
            command, output = next(scripted)
            self.assertEqual(argv, ("fake hdc", "-t", "test-device", *command))
            return subprocess.CompletedProcess(argv, 0, output)

        with ((self.evidence / DEVICE_LOG).open("x", encoding="utf-8") as log,
              patch.object(run_device.subprocess, "run", side_effect=hdc),
              patch.object(run_device, "uuid4", side_effect=token_ids)):
            run_device.probe(log, self.evidence, ("fake hdc", "-t", "test-device"), self.signed)
        self.assertIsNone(next(scripted, None))
        with self.unsigned.open("rb") as stream:
            signed = verify_haps(stream, self.signed, self.report)
        self.device_report = device_receipt(
            self.evidence, "test-device", REVISION, self.original, self.report["unsigned_hap"], signed)
        self.device_path = self.evidence / DEVICE_RECEIPT
        self.device_digest = write_receipt(self.device_path, self.device_report)

    def replay(self, ci=None, device=None, revision=REVISION):
        with patch.object(replay_device, "checkout_revision", return_value=REVISION):
            return replay_device.replay(self.receipt, self.unsigned, self.signed, self.evidence,
                                        revision, ci or self.original, device or self.device_digest)

    def test_raw_live_capture_replays_exact_processes_and_no_other_bundles(self):
        self.capture()
        result = self.replay()
        launches = result["lifecycle"]["launches"]
        self.assertEqual([row["pid"] for row in launches], [201, 202, 203])
        self.assertEqual([row["udp_ipv6_port"] for row in launches], [4098, 4098, 0])
        expected = {DEVICE_LOG, *(hilog_name(stage) for stage in range(1, 4))}
        self.assertEqual(set(result["evidence"]), expected)
        self.assertTrue((self.evidence / hilog_name(1)).read_bytes().endswith(b"\r\n"))
        self.assertNotIn(b"private.other.bundle", (self.evidence / DEVICE_LOG).read_bytes())

    def test_replay_requires_original_digests_candidate_and_haps(self):
        self.capture()
        with self.assertRaisesRegex(ValueError, "Device receipt does not match the separately recorded"):
            self.replay(device="3" * 64)
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            self.replay(revision="3" * 40)
        with self.assertRaisesRegex(ValueError, "candidate and CI receipt"):
            self.replay(ci="3" * 64)
        with self.signed.open("ab") as stream:
            stream.write(b"other signing metadata")
        with self.assertRaisesRegex(ValueError, "original device receipt"):
            self.replay()

    def test_replay_rejects_removed_or_replaced_hilog_even_if_profile_is_valid(self):
        self.capture()
        path = self.evidence / hilog_name(2)
        original = path.read_bytes()
        path.write_bytes(original.replace(b"  202  ", b"  599  "))
        with self.assertRaisesRegex(ValueError, "original device receipt"):
            self.replay()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.replay()

    def test_replay_checks_pid_identity_ports_token_time_and_cleanup(self):
        self.capture()
        path = self.evidence / hilog_name(3)
        original = path.read_bytes()
        for old, new, error in (
            (b"  203  ", b"  202  ", "reused a previous pid"),
            (b"      13.", b"      11.", "backwards in device boot time"),
            (b"\r\n", b"\n" + original, "multiple receipts"),
            (b"a" * 64, b"b" * 64, "changed GNUnet's peer identity"),
            (b"0 0 0\r\n", b"0 0 10\r\n", "invalid listener ports"),
            (b"0" * 31 + b"3", b"0" * 31 + b"4", "No matching raw HiLog"),
        ):
            with self.subTest(error=error):
                path.write_bytes(original.replace(old, new))
                with self.assertRaisesRegex((RuntimeError, ValueError), error):
                    self.replay()
        path.write_bytes(original)
        trace = self.evidence / DEVICE_LOG
        trace.write_bytes(trace.read_bytes().replace(b"msg:uninstall bundle successfully.", b"msg:uninstall failed."))
        with self.assertRaisesRegex(RuntimeError, "did not confirm the consumer uninstall"):
            self.replay()

    def test_replay_rejects_a_reused_token_even_with_a_new_pid(self):
        self.capture()
        first_token = b"0" * 31 + b"1"
        second_token = b"0" * 31 + b"2"
        for name in (DEVICE_LOG, hilog_name(2)):
            path = self.evidence / name
            path.write_bytes(path.read_bytes().replace(second_token, first_token))
        with self.assertRaisesRegex(ValueError, "reused a previous token"):
            self.replay()


if __name__ == "__main__":
    unittest.main()
