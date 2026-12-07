#!/usr/bin/env python3
"""Check desktop profiles and release evidence without starting GNUnet."""

import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode
from zipfile import ZipFile

import elf_runtime
import foreground_evidence as foreground
import fs_publish_evidence as publish
import fs_tree_evidence as tree
import package
import resolver_evidence as resolver
import windows_runtime
from foreground_probe import packaged_environment


PEER = "1" * 64
NODE_PEERS = {"ipv4-tcp-udp": PEER, "ipv6-tcp-udp": "2" * 64,
              "ipv4-quic-http3": "3" * 64, "ipv6-quic-http3": "4" * 64}
MANAGED_PEER = "1" * 51 + "0"
MANAGED_HELLO = (f"gnunet://hello/{MANAGED_PEER}/{'2' * 102}0/18446744073709551615"
                 "?tcp=127.0.0.1%3A12003&udp=127.0.0.1%3A12004&udp=%5B%3A%3A1%5D%3A12005")
MANAGER_LOG = (f"READY {PEER} tcp=none udp=none\nSTOPPED\n" * 2).encode()
WINDOWS_PROGRAMS = {"bin/gnunet-node.exe": 7, "lib/gnunet/libexec/gnunet-service-arm.exe": 9}
ELF_PATHS = ("bin/gnunet-node", "bin/gnunet-base32", "lib/gnunet/libexec/gnunet-service-arm")
ELF_PROGRAMS = {system: dict.fromkeys(ELF_PATHS, [libc]) for system, libc in (
    ("FreeBSD", "/lib/libc.so.7"), ("Linux", "/lib/libc.so.6"),
)}


def fixture_archive(archive, system, data):
    if system == "Windows":
        with ZipFile(archive, "w") as bundle:
            for name in WINDOWS_PROGRAMS:
                bundle.writestr(f"{package.ARCHIVE_ROOT}/{name}", data)
    elif system in ELF_PROGRAMS:
        with tarfile.open(archive, "w:gz") as bundle:
            for name in (*ELF_PATHS, "share/gnunet/config.d/00-paths.conf"):
                member = tarfile.TarInfo(f"{package.ARCHIVE_ROOT}/{name}")
                member.mode = 0o755 if name in ELF_PATHS else 0o644
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
    else:
        archive.write_bytes(data)


def publish_rows(system):
    separator = b"\\" if system == "Windows" else b"/"
    root = publish.ROOT.encode("ascii")
    paths = [separator.join([root, *(part.encode("ascii") for part in file)]) + b"\0"
             for file in publish.FILES]
    top, first, second = paths
    return [(421, root + b"\0"), (420, top), (421, first.rsplit(separator, 1)[0] + b"\0"),
            (420, first), (420, second), (421, b"..\0"), (421, b"..\0"), (424, b""),
            *((425, payload + publish.EMPTY_V2) for payload in reversed(paths)), (426, b"")]


def encode_publish_rows(rows):
    return b"".join(publish.HEADER.pack(publish.HEADER.size + len(payload), kind) + payload
                    for kind, payload in rows)


def write_node_cycle(directory, profile, phase, peer):
    port = 12001 if phase == "start" else 12011
    endpoints = {protocol: foreground.socket_label(profile.loopback, port + index)
                 for index, protocol in enumerate(profile.protocols)}
    fields = {"tcp": "none", "udp": "none", **endpoints}
    labels = " ".join(f"{protocol}={address}" for protocol, address in fields.items())
    ready = f"READY {peer} {labels}\nSTOPPED\n"
    (directory / profile.artifact(phase, "stdout")).write_bytes(ready.encode("ascii"))
    label = base64.b32encode(bytes.fromhex(peer)).rstrip(b"=").decode("ascii").translate(
        str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", foreground.GNUNET_BASE32))
    hello = f"gnunet://hello/{label}/{'0' * 103}/18446744073709551615?{urlencode(endpoints)}\n"
    (directory / profile.artifact(phase, "hello")).write_bytes(hello.encode("ascii"))


def write_foreground(directory, system="Linux"):
    directory.mkdir(exist_ok=True)
    for name in foreground.LOGS:
        (directory / name).write_bytes(b"probe output\n" if name in foreground.OBSERVATIONS else b"")
    for profile in foreground.NODE_PROFILES:
        for phase in foreground.NODE_PHASES:
            write_node_cycle(directory, profile, phase, NODE_PEERS[profile.name])
    for name in foreground.ARM_PEER_LOGS.values():
        (directory / name).write_bytes(b"READY topology address-coverage=MetadataOnly\nSTOPPED\n")

    def events(name, rows, prefix=""):
        (directory / name).write_text("".join(prefix + json.dumps(row) + "\n" for row in rows))

    events(foreground.CONSOLE, [{"command": "gnunet-transport-certificate-creation",
                                 "certificate_sha256": "4" * 64}], "CREDENTIAL_OBSERVATION ")
    if system in ELF_PROGRAMS:
        with (directory / foreground.CONSOLE).open("a", encoding="utf-8") as trace:
            print(elf_runtime.observation_prefix(system) + json.dumps(ELF_PROGRAMS[system]), file=trace)
    elif system == "Windows":
        with (directory / foreground.CONSOLE).open("a", encoding="utf-8") as trace:
            print(windows_runtime.OBSERVATION + json.dumps(WINDOWS_PROGRAMS), file=trace)
    arm = {"before_trigger": "statistics (binary='gnunet-service-statistics', status=stopped)",
           "after_trigger": "statistics (binary='gnunet-service-statistics', status=started)",
           "statistics": "42", "manager_exit": 0, "remaining_ipc": [], "database_after": "a" * 64}
    key = "000G0522TTKQESZ9KPRT2K0RA9ZC8YMD52D2XYVYVGPDCNPMWHH9QXXF4W"
    records = ["package-check.package-zone:", f"  EDKEY 31536000000000 [prC] {key}"]
    delegation = {"key": key, "before": [], "imported": records, "invalid_exit": 1, "after_invalid": records}
    events(foreground.ARM, [{**arm, "phase": "start", "before_set": [], "persistent_set": "42", "database_before": None,
                             "gns_uri": delegation},
                            {**arm, "phase": "restart", "database_before": arm["database_after"]}], "ARM_OBSERVATION ")
    started = [f"{service} (binary='{binary}', status=started)"
               for service, binary in foreground.ARM_PEER_SERVICES.items()]
    unknown = "hostlist (binary='gnunet-daemon-hostlist', status=unknown)"
    commands = (
        (["gnunet-pils", "--once"], [MANAGED_PEER]),
        (["gnunet-transport", "-a"], ["No virtual links."]),
        (["gnunet-cadet", "--peers"], []),
        (["gnunet-hello", "--export-hello"], [MANAGED_HELLO]),
        (["gnunet-statistics", "-s", "zonemaster", "-n", "Workers running", "-q"], ["  1"]),
        (["gnunet-arm", "-T", "20 s", "-q", "-I", "-a"], [unknown, *started, unknown]),
    )
    with (directory / foreground.ARM).open("a", encoding="utf-8") as trace:
        for phase in foreground.ARM_PEER_PHASES:
            for command, output in commands:
                row = {"kind": "managed-command", "phase": phase, "command": command, "exit": 0, "output": output}
                print(foreground.ARM_PEER_OBSERVATION + json.dumps(row), file=trace)
            row = {"kind": "managed-phase", "phase": phase, "manager_exit": 0, "remaining_ipc": []}
            print(foreground.ARM_PEER_OBSERVATION + json.dumps(row), file=trace)
    records = [
        {"record": record, "query": query, "native": [result], "resolver": [result], "status": "matched"}
        for record, query, result in (("A", "localhost", "127.0.0.1"), ("AAAA", "localhost", "::1"))
    ]
    records.extend([
        {"record": "PTR", "query": "127.0.0.1", "native": ["localhost"], "resolver": ["localhost"], "status": "matched"},
        {"probe": "gnunet-resolver", "query": "127.0.0.1", "exit": 0,
         "expected": ["localhost"], "stdout": ["Localhost."], "status": "matched"},
        {"record": "PTR", "query": "::1", "native": [], "resolver": [], "status": "unavailable"},
        {"probe": "gnunet-resolver", "query": "::1", "exit": 0,
         "expected": ["::1"], "stdout": ["::1"], "status": "numeric-fallback"},
    ])
    events(resolver.LOG, records)
    original = {"uri": "gnunet://fs/chk/1", "download_sha256": "1" * 64}
    events(foreground.PUBLICATION, [
        {"catalog": "initialized"},
        {"phase": "auto-share-start", "file": "first.txt", "source_sha256": "1" * 64, **original},
        {"phase": "storage-retired", "remaining_ipc": []},
        {"phase": "original-after-restart", **original},
        {"phase": "auto-share-restart", "file": "second.txt", "uri": "gnunet://fs/chk/2",
         "source_sha256": "2" * 64, "download_sha256": "2" * 64},
        {"phase": "missing-catalog", "exit": 1, "stdout": [], "image": "missing",
         "diagnostic": foreground.MISSING_CATALOG_DIAGNOSTIC,
         "wal_before_sha256": None, "wal_after_sha256": None},
        {"catalog": "external", "remaining_ipc": [], "source_state": []},
    ], foreground.PUBLICATION_OBSERVATION)
    members = {"album": None, "album/nested": None, "album/nested.gnd": "2" * 64,
               **{f"album/{file}": hashlib.sha256(data).hexdigest() for file, data in tree.CONTENTS.items()}}
    events(tree.LOG, [{
        "root_uri": f"gnunet://fs/chk/{'1' * 103}.{'2' * 103}.512",
        "nested_uri": f"gnunet://fs/chk/{'3' * 103}.{'4' * 103}.256",
        "outputs": {
            "plain": {"album": "1" * 64, "nested": "2" * 64},
            "sibling": {"album.gnd": "1" * 64, **members},
            "inside": {"album/.gnd": "1" * 64, **members},
        },
    }], tree.OBSERVATION)
    (directory / publish.LOG).write_bytes(encode_publish_rows(publish_rows(system)))


class DesktopProfiles(unittest.TestCase):
    def test_foreground_environment_drops_host_service_configuration(self):
        prefix = Path("archive")
        with patch.dict(os.environ, {"LISTEN_FDS": "3", "LISTEN_FDNAMES": "arm:cadet:transport", "listen_pid": "1",
                                    "GNUNET_HOME": "host", "XDG_CONFIG_HOME": "host", "PATH": "host",
                                    "LD_LIBMAP": "host", "DYLD_LIBRARY_PATH": "host",
                                    "KEEP_ME": "preserved"}, clear=True):
            bindir = str(prefix / "bin")
            for windows in (True, False):
                with self.subTest(windows=windows), patch("foreground_probe.WINDOWS", windows):
                    self.assertEqual(packaged_environment(prefix), {
                        "KEEP_ME": "preserved",
                        "PATH": bindir if windows else os.pathsep.join((bindir, os.defpath)),
                    })

    def test_isolated_entrypoint_loads_helpers_outside_the_checkout(self):
        entrypoint = Path(package.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as cwd:
            output = subprocess.check_output([sys.executable, "-I", "-B", entrypoint, "matrix"],
                                             cwd=cwd, timeout=10)
        self.assertEqual(json.loads(output), {"include": package.desktop_profiles()})

    def test_archives_select_exact_profiles_including_freebsd_release(self):
        profiles = package.desktop_profiles()
        for profile in profiles:
            with self.subTest(profile=profile["name"]):
                self.assertEqual(package.archive_profile(Path(profile["path"])), profile)
        with self.assertRaisesRegex(ValueError, "unknown desktop profile"):
            package.archive_profile(Path("gnunet-node-x86_64-unknown-freebsd.tar.gz"))

    def test_freebsd_host_needs_the_selected_kernel_and_userland(self):
        profile = next(profile for profile in package.desktop_profiles() if profile["system"] == "FreeBSD")
        selected = f"{profile['release']}-RELEASE"
        wrong = f"{profile['release']}0-RELEASE"
        machine = {"x86_64": "amd64", "aarch64": "arm64"}[profile["machine"]]
        for kernel, userland in ((selected, selected + "-p1"), (wrong, selected), (selected, wrong)):
            with (self.subTest(kernel=kernel, userland=userland),
                  patch.object(package, "host_identity",
                               return_value={"system": "FreeBSD", "machine": machine, "release": kernel}),
                  patch.object(package.platform, "version", return_value="FreeBSD test kernel"),
                  patch.object(package.subprocess, "check_output", return_value=userland)):
                if kernel == wrong or userland == wrong:
                    with self.assertRaisesRegex(ValueError, "wrong native host"):
                        package.native_host(profile)
                else:
                    self.assertEqual(package.native_host(profile)["userland_release"], userland)

    def test_matrix_rejects_ambiguous_or_missing_platforms(self):
        rows = json.loads(package.PROFILES.read_text())
        for changed in ([*rows, rows[0]], [r for r in rows if "windows" not in r["target"]],
                        [{**rows[0], "system": "Windows"}, *rows[1:]],
                        [{**rows[0], "target": "x86_64-unknown-haiku"}, *rows[1:]],
                        [{**rows[0], "release": "1.2"}, *rows[1:]],
                        [{k: v for k, v in r.items() if k != "release"} for r in rows]):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as tmp:
                matrix = Path(tmp) / "profiles.json"
                matrix.write_text(json.dumps(changed), encoding="utf-8")
                with self.assertRaises(ValueError):
                    package.desktop_profiles(matrix)

    def test_matrix_cannot_drop_one_architecture_from_a_required_platform(self):
        rows = json.loads(package.PROFILES.read_text())
        targets = {row["target"] for row in rows}
        with tempfile.TemporaryDirectory() as tmp:
            matrix = Path(tmp) / "profiles.json"
            for target in sorted(targets):
                with self.subTest(target=target):
                    matrix.write_text(json.dumps([row for row in rows if row["target"] != target]), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, f"missing required desktop targets: {target}$"):
                        package.desktop_profiles(matrix)

    def test_matrix_rejects_an_architecture_supported_only_on_other_platforms(self):
        rows = json.loads(package.PROFILES.read_text())
        freebsd = next(row for row in rows if row["target"].endswith("-freebsd"))
        extra = {**freebsd, "target": "aarch64-unknown-freebsd"}
        with tempfile.TemporaryDirectory() as tmp:
            matrix = Path(tmp) / "profiles.json"
            matrix.write_text(json.dumps([*rows, extra]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported desktop target or runner: .*aarch64-unknown-freebsd"):
                package.desktop_profiles(matrix)


class DesktopReceipt(unittest.TestCase):
    def test_fs_publish_observation_checks_tree_and_reverse_metadata_frames(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / publish.LOG
            for system in ("Linux", "Windows"):
                rows = publish_rows(system)
                path.write_bytes(encode_publish_rows(rows))
                self.assertEqual(publish.validate(path, system), {"counted_files": 3, "metadata": "disabled"})
                for invalid, reason in (
                    (rows[:5] + rows[6:], "tree"),
                    (rows[:7] + rows[8:], "COUNTING_DONE"),
                    (rows[:8] + rows[8:11][::-1] + rows[11:], "reverse file order"),
                    (rows[:8] + [(425, rows[8][1][:-1] + b"\x01")] + rows[9:], "empty v2"),
                    (rows[:-1], "FINISHED"),
                ):
                    with self.subTest(system=system, reason=reason):
                        path.write_bytes(encode_publish_rows(invalid))
                        with self.assertRaisesRegex(ValueError, reason):
                            publish.validate(path, system)

    def test_foreground_requires_all_logs_and_preserves_peer_identity(self):
        profile = {"system": "Linux"}
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "archive.tar.gz"
            fixture_archive(archive, profile["system"], b"test archive bytes")
            observations = Path(tmp) / package.FOREGROUND
            write_foreground(observations)
            for name in foreground.LOGS:
                evidence = observations / name
                original = evidence.read_bytes()
                evidence.unlink()
                with self.subTest(log=name), self.assertRaisesRegex(ValueError, "missing"):
                    package.check_foreground(observations, profile, archive)
                evidence.write_bytes(original)
            for node in foreground.NODE_PROFILES:
                path = observations / node.artifact("restart", "stdout")
                original = path.read_bytes()
                path.write_bytes(original.replace(NODE_PEERS[node.name].encode(), b"5" * 64))
                with self.subTest(node=node.name), self.assertRaisesRegex(ValueError, "restart changed the peer identity"):
                    package.check_foreground(observations, profile, archive)
                path.write_bytes(original)

    def test_foreground_rejects_stale_hello_and_reused_peer(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_foreground(directory)
            self.assertEqual({name: row["peer_identity"] for name, row in foreground.nodes(directory).items()}, NODE_PEERS)
            for node in foreground.NODE_PROFILES:
                restart = directory / node.artifact("restart", "hello")
                original = restart.read_bytes()
                restart.write_bytes((directory / node.artifact("start", "hello")).read_bytes())
                with self.subTest(node=node.name), self.assertRaisesRegex(ValueError, "does not match the bound"):
                    foreground.nodes(directory)
                restart.write_bytes(original)
            first, *_, second = foreground.NODE_PROFILES
            for phase in foreground.NODE_PHASES:
                write_node_cycle(directory, second, phase, NODE_PEERS[first.name])
            with self.assertRaisesRegex(ValueError, "reused the same peer identity"):
                foreground.nodes(directory)

    def test_ipv6_hello_is_bound_to_original_peer_and_exact_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for node in (profile for profile in foreground.NODE_PROFILES if profile.loopback.version == 6):
                with self.subTest(profile=node.name):
                    write_node_cycle(directory, node, "start", NODE_PEERS[node.name])
                    stdout = (directory / node.artifact("start", "stdout")).read_bytes()
                    ready = foreground.node_ready(stdout.splitlines()[0], node)
                    line = (directory / node.artifact("start", "hello")).read_bytes()
                    hello = foreground.node_hello_line(line)
                    self.assertTrue(foreground.matches_node_hello(hello, ready))
                    self.assertFalse(foreground.matches_node_hello(hello.replace("12001", "12009"), ready))
                    self.assertFalse(foreground.matches_node_hello(hello.replace("%5B%3A%3A1%5D", "127.0.0.1"), ready))
                    self.assertFalse(foreground.matches_node_hello(hello.split("&")[0], ready))
                    prefix, query = hello.split("?", 1)
                    extra = "quic" if "tcp" in node.protocols else "tcp"
                    self.assertFalse(foreground.matches_node_hello(f"{hello}&{extra}=%5B%3A%3A1%5D%3A12009", ready))
                    with self.assertRaisesRegex(ValueError, "does not name the READY peer"):
                        other = foreground.NodeReady(PEER, ready.endpoints)
                        foreground.matches_node_hello(hello, other)
                    with self.assertRaisesRegex(ValueError, "duplicate node HELLO endpoint"):
                        foreground.matches_node_hello(f"{prefix}?{query}&{query}", ready)
                    with self.assertRaisesRegex(ValueError, "bounded URL line"):
                        foreground.node_hello_line(line + line)

    def test_quic_readiness_requires_both_bindings_and_no_tcp_or_udp(self):
        node = next(profile for profile in foreground.NODE_PROFILES if profile.name == "ipv6-quic-http3")
        ready = f"READY {NODE_PEERS[node.name]} tcp=none udp=none quic=[::1]:12001 http3=[::1]:12002".encode()
        for invalid in (ready.removesuffix(b" http3=[::1]:12002"), ready + b" http3=[::1]:12003",
                        ready + b" unix_mtu=256", ready.replace(b"tcp=none", b"tcp=[::1]:12005"),
                        ready.replace(b"udp=none", b"udp=[::1]:12006"), ready.replace(b"[::1]", b"127.0.0.1"),
                        ready.replace(b"http3=[::1]:12002", b"http3=none")):
            with self.subTest(ready=invalid), self.assertRaises(ValueError):
                foreground.node_ready(invalid, node)

    def test_foreground_requires_observed_packaged_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "foreground"
            archive = Path(tmp) / "node.tar.gz"
            fixture_archive(archive, "Linux", b"candidate")
            cases = (
                (foreground.CONSOLE, b'"certificate_sha256":', b'"unknown":', "transport certificate observation"),
                (foreground.ARM, b'"manager_exit": 0', b'"manager_exit": 1', "clean ARM stop"),
                (foreground.ARM, b'"statistics": "42"', b'"statistics": "41"', "persisted value"),
                (foreground.ARM, b"gnunet-service-statistics', status=started",
                 b"gnunet-service-statistics', status=stopped", "missing activation"),
                (foreground.ARM, b'"database_before": "a', b'"database_before": "b', "original STATISTICS database"),
                (foreground.ARM, b'"gns_uri":', b'"other":', "expected a packaged GNS URI import"),
                (foreground.ARM, b'  EDKEY ', b'  PKEY ', "did not return the imported GNS delegation"),
                (foreground.ARM, b'"invalid_exit": 1', b'"invalid_exit": 0', "malformed GNS URI"),
                (foreground.ARM, b'"after_invalid": ["package-check', b'"after_invalid": ["changed',
                 "zone unchanged"),
                (foreground.ARM, b"&udp=127.0.0.1%3A12004", b"", "HELLO lacks TCP or UDP"),
                (foreground.ARM, b"tcp=127.0.0.1%3A12003", b"tcp=127.0.0.1%3A0", "bound loopback endpoint"),
                (foreground.ARM, b"tcp=127.0.0.1%3A12003", b"tcp=192.0.2.1%3A12003", "bound loopback endpoint"),
                (foreground.ARM, b"gnunet-communicator-udp', status=started", b"gnunet-communicator-udp', status=failed",
                 "services were not all running"),
                (foreground.ARM_PEER_LOGS["restart"], b"READY topology", b"NOT READY topology", "did not report readiness"),
                (resolver.LOG, b'"exit": 0', b'"exit": 1', "packaged Resolver CLI"),
                (foreground.PUBLICATION, b'"download_sha256": "2', b'"download_sha256": "3', "local CHK download"),
                (tree.LOG, b'"album/.gnd": "1', b'"album/.gnd": "3', "recursive FS inside layout"),
                (tree.LOG, b'"album/nested/child.txt":', b'"album/child.txt":', "recursive FS sibling layout"),
                (tree.LOG, b'"plain": {"album":', b'"plain": {"album.gnd":', "plain FS downloads"),
            )
            for name, original, replacement, error in cases:
                with self.subTest(log=name, change=replacement):
                    write_foreground(directory)
                    path = directory / name
                    path.write_bytes(path.read_bytes().replace(original, replacement))
                    with self.assertRaisesRegex(ValueError, error):
                        package.check_foreground(directory, {"system": "Linux"}, archive)

    def test_resolver_evidence_requires_the_ipv6_cli_to_match_the_original_ptr(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_foreground(directory)
            log = directory / resolver.LOG
            self.assertEqual(resolver.validate(log, "Linux"), {"127.0.0.1": "matched", "::1": "numeric-fallback"})
            rows = log.read_text(encoding="utf-8").splitlines(keepends=True)
            log.write_text("".join(rows[:-2]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "both families"):
                resolver.validate(log, "Linux")
            log.write_text("".join(rows[:-1] + [rows[-1].replace('"stdout": ["::1"]', '"stdout": ["127.0.0.1"]')]),
                           encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "disagrees.*::1"):
                resolver.validate(log, "Linux")

    def test_publication_intake_requires_storage_restart_recovery_and_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_foreground(directory)
            path = directory / foreground.PUBLICATION
            prefix = foreground.PUBLICATION_OBSERVATION
            rows = [json.loads(line.removeprefix(prefix)) for line in path.read_text().splitlines()]
            self.assertEqual(foreground.publication(path), {
                "original_after_restart_sha256": "1" * 64, "missing_catalog_refused": True,
            })
            for phase, change, error in (
                ("storage-retired", {"remaining_ipc": ["fs"]}, "catalog initialization or retirement"),
                ("original-after-restart", {"uri": "gnunet://fs/chk/2"}, "recover the original CHK bytes"),
                ("original-after-restart", {"download_sha256": "2" * 64}, "recover the original CHK bytes"),
                ("missing-catalog", {"exit": 0}, "missing catalog was not refused"),
                ("missing-catalog", {"diagnostic": "unexpected error"}, "missing catalog was not refused"),
                ("missing-catalog", {"stdout": ["gnunet://fs/chk/2"]}, "missing catalog was not refused"),
                ("missing-catalog", {"image": "recreated"}, "missing catalog was not refused"),
                ("missing-catalog", {"wal_after_sha256": "3" * 64}, "missing catalog was not refused"),
            ):
                with self.subTest(phase=phase, change=change):
                    changed = [{**row, **change} if row.get("phase") == phase else row for row in rows]
                    path.write_text("".join(prefix + json.dumps(row) + "\n" for row in changed))
                    with self.assertRaisesRegex(ValueError, error):
                        foreground.publication(path)

    def test_default_arm_restart_requires_successful_commands_and_clean_retirement(self):
        cases = (
            ("gnunet-cadet", {"exit": 1}, "invalid restart gnunet-cadet command observation"),
            ("gnunet-transport", {"command": ["gnunet-transport", "-i"]},
             "invalid restart gnunet-transport command observation"),
            ("gnunet-statistics", {"output": ["  0"]}, "did not report readiness at restart"),
            ("gnunet-pils", {"output": ["2" * 51 + "0"]}, "restart changed peer identity"),
            (None, {"remaining_ipc": ["arm"]}, "did not retire cleanly at restart"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "foreground"
            archive = Path(tmp) / "node.tar.gz"
            fixture_archive(archive, "Linux", b"candidate")
            write_foreground(directory)
            trace = directory / foreground.ARM
            lines = trace.read_text(encoding="utf-8").splitlines()
            prefix = foreground.ARM_PEER_OBSERVATION
            failed_udp = "communicator-udp (binary='gnunet-communicator-udp', status=failed)"
            for command, changes, reason in (*cases, ("gnunet-arm", {}, "services were not all running at restart")):
                with self.subTest(command=command, changes=changes):
                    changed = lines[:]
                    for index, line in enumerate(lines):
                        if not line.startswith(prefix):
                            continue
                        row = json.loads(line.removeprefix(prefix))
                        if row["phase"] == "restart" and row.get("command", [None])[0] == command:
                            if command == "gnunet-arm":
                                row["output"].append(failed_udp)
                            changed[index] = prefix + json.dumps({**row, **changes})
                            break
                    else:
                        self.fail(f"missing fixture command: {command!r}")
                    trace.write_text("\n".join(changed) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, reason):
                        package.check_foreground(directory, {"system": "Linux"}, archive)

    def test_elf_foreground_inventory_must_match_the_exact_archive(self):
        for profile in package.desktop_profiles():
            system = profile["system"]
            if system not in ELF_PROGRAMS:
                continue
            with self.subTest(profile=profile["name"]), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / profile["archive"]
                fixture_archive(archive, system, b"candidate")
                logs = Path(tmp) / "foreground"
                write_foreground(logs, system)
                trace = logs / foreground.CONSOLE
                result = package.check_foreground(logs, profile, archive)
                programs = ELF_PROGRAMS[system]
                self.assertEqual(result["observed"][f"{system.lower()}_runtime_executables"], len(programs))
                with self.assertRaisesRegex(ValueError, "requires the exact archive"):
                    package.check_foreground(logs, profile)
                control, _ = trace.read_text().splitlines()
                prefix = elf_runtime.observation_prefix(system)
                trace.write_text(f"{control}\n")
                with self.assertRaisesRegex(ValueError, "missing.*runtime dependency observation"):
                    package.check_foreground(logs, profile, archive)
                missing = {name: paths for name, paths in programs.items() if name != "bin/gnunet-base32"}
                different = {**missing, "bin/gnunet-other": programs["bin/gnunet-node"]}
                for rows in (missing, different, {**programs, **different}):
                    with self.subTest(programs=rows.keys()):
                        trace.write_text(f"{control}\n{prefix}{json.dumps(rows)}\n")
                        with self.assertRaisesRegex(ValueError, "do not cover the staged executable inventory"):
                            package.check_foreground(logs, profile, archive)

    def test_native_profile_results_assemble_a_candidate_that_passes_offline_intake(self):
        revision = "a" * 40
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        archives, results = (root / name for name in ("archives", "profiles"))
        for directory in (archives, results):
            directory.mkdir()
        for profile in package.desktop_profiles():
            host = {"system": profile["system"], "machine": profile["machine"],
                    "release": profile.get("release", "1.0") + "-RELEASE"}
            with self.subTest(profile=profile["name"]):
                archive = archives / profile["archive"]
                fixture_archive(archive, profile["system"], b"candidate")
                package.write_profile_result(package.profile_result_path(results / archive.name), revision, {
                    "profile": profile["name"], "host": host, "archive": package.archive_identity(archive),
                })

        manifest = root / package.CANDIDATE_MANIFEST
        manifest.write_bytes(package.assemble_candidate(results, revision))
        with (patch.object(package, "checkout_revision", return_value=revision),
              patch.object(package, "archive_programs", side_effect=AssertionError("unexpected archive scan"))):
            self.assertEqual(package.check_candidate(root, package.archive_identity(manifest)["sha256"]), revision)

        result = next(results.iterdir())
        data = json.loads(result.read_bytes())
        result.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            package.assemble_candidate(results, revision)
        result.write_text(json.dumps({**data, "source_revision": "b" * 40}))
        with self.assertRaisesRegex(ValueError, "does not match candidate revision"):
            package.assemble_candidate(results, revision)

    def test_wrong_freebsd_release_never_starts_service(self):
        revision = "1" * 40
        profile = next(p for p in package.desktop_profiles() if p["system"] == "FreeBSD")
        host = {"system": profile["system"], "machine": profile["machine"], "release": profile["release"] + "-RELEASE"}
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            package, checkout_revision=lambda: revision,
            host_identity=lambda: {**host, "release": "0.0-RELEASE"},
        ):
            archive = Path(tmp) / profile["archive"]
            with self.assertRaisesRegex(ValueError, "wrong native host"):
                package.qualify_service(archive)
            self.assertFalse((package.diagnostics_directory(archive) / package.SERVICE_LOG).exists())
            self.assertFalse(package.profile_result_path(archive).exists())

    def test_deferred_service_requires_the_original_foreground_archive(self):
        revision = "a" * 40
        profile = next(p for p in package.desktop_profiles() if p["system"] == "FreeBSD")
        host = {"system": "FreeBSD", "machine": profile["machine"], "release": profile["release"] + "-RELEASE"}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        archive = root / profile["archive"]
        diagnostics = package.diagnostics_directory(archive)
        diagnostics.mkdir()
        original = b"original service archive"
        archive.write_bytes(original)
        handoff = package.foreground_result_path(archive)
        package.write_profile_result(handoff, revision, {
            "profile": profile["name"], "host": host, "archive": package.archive_identity(archive),
        })
        profile_result = package.profile_result_path(archive)
        service = [sys.executable, "-I", "-c", f"import sys; sys.stdout.buffer.write({MANAGER_LOG!r})"]
        with (patch.multiple(package, checkout_revision=lambda: revision,
                             native_host=lambda _: host, service_command=lambda _: service),
              patch.object(package, "archive_programs", side_effect=AssertionError("unexpected archive scan"))):
            archive.write_bytes(b"different archive")
            with self.assertRaisesRegex(ValueError, "qualified identity"):
                package.qualify_service(archive)
            self.assertFalse((diagnostics / package.SERVICE_LOG).exists())
            self.assertFalse(profile_result.exists())
            archive.write_bytes(original)
            package.qualify_service(archive)
        self.assertFalse(handoff.exists())
        self.assertEqual(package.read_profile_result(profile_result, profile, revision)["archive"],
                         package.archive_identity(archive))


class DesktopDeployment(unittest.TestCase):
    revision = "2" * 40
    image = "release-image-identifier"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve(strict=True)
        self.enterContext(patch.multiple(package, ROOT=self.root, checkout_revision=lambda: self.revision))
        self.profile = next(p for p in package.desktop_profiles() if p["name"] == "x86_64-unknown-linux-gnu")
        self.name = self.profile["name"]
        self.host = {"system": "Linux", "machine": "x86_64", "release": "6.8", "version": "kernel build",
                     "os_release": {"ID": "ubuntu", "VERSION_ID": "24.04"}}
        self.candidate = self.root / "candidate"
        self.archive = self.candidate / "archives" / self.profile["archive"]
        self.archive.parent.mkdir(parents=True)
        fixture_archive(self.archive, self.profile["system"], b"candidate archive")
        self.seed_candidate()
        (self.root / "target").mkdir()
        self.evidence = self.root / "target/target-deployment"

    @staticmethod
    def candidate_profile(archive, profile, host):
        return {"profile": profile["name"], "host": host, "archive": archive}

    def seed_candidate(self):
        rows = []
        for profile in package.desktop_profiles():
            if profile["name"] == self.name:
                host, archive = self.host, package.archive_identity(self.archive)
            else:
                host = {"system": profile["system"], "machine": profile["machine"],
                        "release": profile.get("release", "1.0") + "-RELEASE"}
                archive = {"name": profile["archive"], "bytes": 1, "sha256": "1" * 64}
            rows.append(self.candidate_profile(archive, profile, host))
        self.manifest = self.candidate / package.CANDIDATE_MANIFEST
        self.manifest.write_bytes(package.manifest_bytes(package.candidate_report(rows, self.revision)))
        self.manifest_sha256 = self.digest(self.manifest)

    def seed_all_candidate_profiles(self, profiles):
        archives = self.candidate / "archives"
        hosts, rows = {}, []
        for profile in profiles:
            name = profile["name"]
            system = profile["system"]
            extra = {"Linux": {"os_release": {"ID": "linux"}},
                     "Darwin": {"macos_version": "15.1", "macos_build": "24B83"},
                     "Windows": {"windows_version": [10, 0, 26100], "windows_edition": "Professional"},
                     "FreeBSD": {"userland_release": profile.get("release", "14.5") + "-RELEASE"}}
            host = {"system": system, "machine": profile["machine"],
                    "release": profile.get("release", "1.0") + "-RELEASE",
                    "version": "image build", **extra[system]}
            hosts[name] = host
            archive = archives / profile["archive"]
            fixture_archive(archive, system, name.encode())
            rows.append(self.candidate_profile(package.archive_identity(archive), profile, host))
        report = package.candidate_report(rows, self.revision)
        self.manifest.write_bytes(package.manifest_bytes(report))
        self.manifest_sha256 = self.digest(self.manifest)
        return hosts

    @staticmethod
    def digest(path):
        return package.archive_identity(path)["sha256"]

    def produce(self, *, incomplete=False):
        def verify_archive(archive, _work, logs, system, *, env):
            self.assertNotEqual(archive, self.archive)
            self.assertEqual(archive.read_bytes(), self.archive.read_bytes())
            write_foreground(logs)
            if incomplete:
                (logs / resolver.LOG).unlink()
            return package.archive_programs(archive, system)

        def service(command, log, *, env):
            log.write_bytes(MANAGER_LOG)
            return subprocess.CompletedProcess(command, 0)

        output = io.StringIO()
        with (patch.multiple(package, native_host=lambda _: self.host, verify_archive=verify_archive, run_logged=service),
              contextlib.redirect_stdout(output)):
            package.qualify_deployment(self.candidate, self.name, self.image, self.evidence, self.manifest_sha256)
        receipt = self.evidence / package.DEPLOYMENT_RECEIPT
        self.assertIn(f"Deployment receipt SHA-256: {self.digest(receipt)}", output.getvalue())
        return receipt

    def check(self, digest, *, name=None, image=None):
        return package.check_deployment(self.candidate, name or self.name, image or self.image, self.evidence,
                                        digest, self.manifest_sha256)

    def test_frozen_evidence_can_be_checked_without_a_native_host_or_running_actors(self):
        receipt = self.produce()
        with patch.object(package, "native_host", side_effect=AssertionError("unexpected native query")), \
                patch.object(package, "verify_archive", side_effect=AssertionError("unexpected actor")):
            self.assertEqual(self.check(self.digest(receipt)), self.revision)

    def test_desktop_image_set_requires_every_profile_and_the_same_candidate(self):
        profiles = package.desktop_profiles()
        hosts = self.seed_all_candidate_profiles(profiles)
        original = self.produce()
        report = json.loads(original.read_bytes())
        candidate = json.loads(self.manifest.read_bytes())
        collected = self.root / "image-set"
        collected.mkdir()
        index = collected / "index.json"
        rows = []
        for profile, selected in zip(profiles, candidate["profiles"], strict=True):
            name = profile["name"]
            image_id = f"image-{name}"
            destination = collected / name
            shutil.copytree(self.evidence, destination)
            receipt = destination / package.DEPLOYMENT_RECEIPT
            foreground_logs = destination / package.FOREGROUND
            write_foreground(foreground_logs, profile["system"])
            receipt.write_text(json.dumps({**report, "target": profile["target"], "profile": name,
                                           "declared_image": image_id, "host": hosts[name],
                                           "foreground": package.check_foreground(
                                               foreground_logs, profile, self.candidate / "archives" / profile["archive"]),
                                           "candidate": {"manifest_sha256": self.manifest_sha256,
                                                         "profile": selected}}))
            rows.append({"profile": name, "image_id": image_id, "receipt_sha256": self.digest(receipt)})
        index.write_text(json.dumps(rows))
        index_sha256 = self.digest(index)

        def check_index(digest=None):
            return package.check_deployments(self.candidate, collected, self.manifest_sha256,
                                             digest if digest is not None else self.digest(index))

        verified = check_index(index_sha256)
        self.assertEqual(verified["candidate_manifest_sha256"], self.manifest_sha256)
        self.assertEqual(verified["deployment_index_sha256"], index_sha256)
        self.assertEqual([row["profile"] for row in verified["profiles"]], [p["name"] for p in profiles])

        for profile in profiles:
            archive = self.candidate / "archives" / profile["archive"]
            original_bytes = archive.read_bytes()
            try:
                with self.subTest(replaced=archive.name):
                    fixture_archive(archive, profile["system"], b"replacement package bytes")
                    with self.assertRaisesRegex(ValueError, "archive does not match its qualified identity"):
                        check_index(index_sha256)
                if profile["system"] == "Darwin":
                    with self.subTest(missing=archive.name):
                        archive.unlink()
                        with self.assertRaisesRegex(ValueError, "missing"):
                            check_index(index_sha256)
            finally:
                archive.write_bytes(original_bytes)

        first = rows[0]
        receipt = collected / first["profile"] / package.DEPLOYMENT_RECEIPT
        original = receipt.read_bytes()
        replacement = "replacement-image"
        receipt.write_text(json.dumps({**json.loads(original), "declared_image": replacement}))
        index.write_text(json.dumps([{**first, "image_id": replacement, "receipt_sha256": self.digest(receipt)},
                                     *rows[1:]]))
        with self.assertRaisesRegex(ValueError, "deployment index does not match the separately recorded SHA-256"):
            check_index(index_sha256)
        self.assertEqual(check_index()["profiles"][0]["image_id"], replacement)
        receipt.write_bytes(original)

        index.write_text(json.dumps(rows[:-1]))
        with self.assertRaisesRegex(ValueError, "missing deployment profiles"):
            check_index()
        index.write_text(json.dumps([*rows, rows[0]]))
        with self.assertRaisesRegex(ValueError, "repeated deployment profile"):
            check_index()
        receipt = collected / rows[-1]["profile"] / package.DEPLOYMENT_RECEIPT
        wrong = json.loads(receipt.read_bytes())
        wrong["candidate"]["manifest_sha256"] = "0" * 64
        receipt.write_text(json.dumps(wrong))
        rows[-1]["receipt_sha256"] = self.digest(receipt)
        index.write_text(json.dumps(rows))
        with self.assertRaisesRegex(ValueError, "does not match the frozen candidate"):
            check_index()

    def test_wrong_manifest_digest_rejects_coherent_candidate_before_artifacts_or_actors(self):
        self.seed_all_candidate_profiles(package.desktop_profiles())
        self.assertEqual(package.check_candidate(self.candidate, self.manifest_sha256), self.revision)

        wrong_digest = "0" * 64
        operations = (
            (package.check_candidate, (self.candidate, wrong_digest)),
            (package.check_deployment, (self.candidate, self.name, self.image, self.evidence, "1" * 64, wrong_digest)),
            (package.check_deployments, (self.candidate, self.evidence, wrong_digest, "1" * 64)),
            (package.qualify_deployment, (self.candidate, self.name, self.image, self.evidence, wrong_digest)),
        )
        with (patch.object(package, "require_archive", side_effect=AssertionError("unexpected candidate artifacts")),
              patch.object(package, "native_host", side_effect=AssertionError("unexpected native query")),
              patch.object(package, "verify_archive", side_effect=AssertionError("unexpected actor"))):
            for operation, args in operations:
                with self.subTest(operation=operation.__name__), self.assertRaisesRegex(ValueError, "separately recorded SHA-256"):
                    operation(*args)
        self.assertFalse(self.evidence.exists())

    def test_missing_runtime_observation_prevents_a_passing_receipt(self):
        with self.assertRaisesRegex(ValueError, "resolver.jsonl"):
            self.produce(incomplete=True)
        receipt = self.evidence / package.DEPLOYMENT_RECEIPT
        self.assertEqual(json.loads(receipt.read_bytes())["status"], "failed")
        with self.assertRaisesRegex(ValueError, "no passing"):
            self.check(self.digest(receipt))

    def test_digest_and_complete_receipt_contract_are_enforced(self):
        receipt = self.produce()
        original = json.loads(receipt.read_bytes())
        digest = self.digest(receipt)
        cases = ({"foreground_exit_code": None}, {"service_exit_code": False}, {"service_exit_code": 1},
                 {"source_revision": "3" * 40}, {"profile": "other"}, {"declared_image": "other"},
                 {"host": {**self.host, "machine": "aarch64"}}, {"host": {**self.host, "os_release": {}}},
                 {"candidate": {}}, {"foreground": {}}, {"service": {}})
        for change in cases:
            with self.subTest(change=change):
                receipt.write_text(json.dumps({**original, **change}))
                # A mismatched digest is rejected even if the replacement
                # rewrites both the receipt and its claimed log hashes.
                with self.assertRaisesRegex(ValueError, "separately recorded SHA-256"):
                    self.check(digest)
                with self.assertRaises(ValueError):
                    self.check(self.digest(receipt))

    def test_requires_exact_requested_profile_and_image_and_frozen_artifacts(self):
        receipt = self.produce()
        digest = self.digest(receipt)
        alternate = next(p for p in package.desktop_profiles() if p["system"] != self.profile["system"])
        with self.assertRaisesRegex(ValueError, "no passing"):
            self.check(digest, name=alternate["name"])
        with self.assertRaisesRegex(ValueError, "wrong desktop profile or deployment image"):
            self.check(digest, image="different-image")
        paths = [self.archive, self.manifest, self.evidence / package.FOREGROUND / foreground.CONSOLE]
        for path in paths:
            with self.subTest(path=path):
                stable = path.read_bytes()
                path.write_bytes(stable + b" ")
                with self.assertRaises(ValueError):
                    self.check(digest)
                path.write_bytes(stable)
        log = self.evidence / package.SERVICE_LOG
        unrelated = self.root / "unrelated.log"
        log.rename(unrelated)
        with self.assertRaisesRegex(ValueError, "missing"):
            self.check(digest)
        try:
            log.symlink_to(unrelated)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
        else:
            with self.assertRaisesRegex(ValueError, "regular file"):
                self.check(digest)

    def test_native_identity_has_platform_specific_required_facts(self):
        extra = {"Linux": {"os_release": {"ID": "ubuntu"}},
                 "Darwin": {"macos_version": "15.1", "macos_build": "24B83"},
                 "Windows": {"windows_version": [10, 0, 26100], "windows_edition": "Professional"},
                 "FreeBSD": {}}
        for profile in package.desktop_profiles():
            system = profile["system"]
            host = {"system": system, "machine": profile["machine"],
                    "release": profile.get("release", "1.0") + "-RELEASE", "version": "image build",
                    **extra[system]}
            if system == "FreeBSD":
                host["userland_release"] = host["release"]
            with self.subTest(profile=profile["name"]):
                package.require_deployment_host(profile, host)
                essential = {"Linux": "os_release", "Darwin": "macos_build", "Windows": "windows_version",
                             "FreeBSD": "userland_release"}[system]
                del host[essential]
                with self.assertRaises(ValueError):
                    package.require_deployment_host(profile, host)


if __name__ == "__main__":
    unittest.main()
