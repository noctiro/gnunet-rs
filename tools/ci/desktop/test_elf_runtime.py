"""Exercise archive coverage and rejection of unresolved ELF libraries."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import elf_runtime
from package_layout import ARCHIVE_ROOT, EXECUTABLE_DIRECTORIES, archive_programs, extract_tar


class ElfRuntime(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("freebsd")
                         or (sys.platform.startswith("linux") and platform.libc_ver()[0] == "glibc"),
                         "requires the native FreeBSD or glibc loader")
    def test_native_loader_traces_base_system_programs(self):
        system = platform.system()
        with TemporaryDirectory() as temporary:
            prefix = Path(temporary)
            for folder in EXECUTABLE_DIRECTORIES:
                directory = prefix / folder
                directory.mkdir(parents=True)
                shutil.copy2("/bin/sh", directory / "gnunet-node")
            output = io.StringIO()
            with redirect_stdout(output):
                elf_runtime.observe(prefix, system)
            row = json.loads(output.getvalue().removeprefix(elf_runtime.observation_prefix(system)))
            expected = {f"{directory}/gnunet-node" for directory in EXECUTABLE_DIRECTORIES}
            self.assertEqual(elf_runtime.validate([row], "probe", expected, system), 2)

    @unittest.skipUnless(os.name == "posix", "requires POSIX executable file modes")
    def test_traces_each_extracted_executable_and_records_paths(self):
        with TemporaryDirectory() as temporary:
            prefix = Path(temporary)
            paths = ("bin/gnunet-node", "bin/gnunet-base32", "lib/gnunet/libexec/gnunet-service-arm")
            for path in paths:
                binary = prefix / path
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch(mode=0o755)
            library = prefix / "libc.so"
            library.touch()
            interpreter = prefix / "ld.so"
            interpreter.touch()

            cases = (
                ("FreeBSD", f"libc.so.7\t{library}\n[vdso]\t[vdso]\n", [str(library)]),
                ("Linux", f"\tlinux-vdso.so.1 (0x7fffd)\n"
                          f"\tlibc.so.6 => {library} (0x7f520)\n"
                          f"\t{interpreter} (0x7f521)\n", sorted([str(library), str(interpreter)])),
            )
            for system, stdout, expected in cases:
                with self.subTest(system=system):
                    calls = []

                    def ldd(command, **options):
                        self.assertEqual(command[0], "/usr/bin/ldd")
                        self.assertEqual(options["env"], {"LC_ALL": "C", "PATH": os.defpath})
                        calls.append(command[-1].relative_to(prefix).as_posix())
                        return subprocess.CompletedProcess(command, 0, stdout, "")

                    output = io.StringIO()
                    with patch.object(elf_runtime.subprocess, "run", side_effect=ldd), redirect_stdout(output):
                        elf_runtime.observe(prefix, system)
                    self.assertCountEqual(calls, paths)
                    raw = output.getvalue()
                    observation = elf_runtime.observation_prefix(system)
                    self.assertTrue(raw.startswith(observation))
                    row = json.loads(raw.removeprefix(observation))
                    self.assertEqual(row, dict.fromkeys(paths, expected))
                    self.assertEqual(elf_runtime.validate([row], "probe", set(paths), system), len(paths))

    def test_archive_inventory_rejects_links_duplicates_and_nonexecutables(self):
        def member(path, kind=tarfile.REGTYPE, mode=0o755):
            entry = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{path}")
            entry.type = kind
            entry.mode = mode
            if entry.isfile():
                entry.size = 1
            elif entry.islnk() or entry.issym():
                entry.linkname = f"{ARCHIVE_ROOT}/bin/gnunet-node"
            return entry

        cases = (
            (member("bin/node-alias", tarfile.LNKTYPE), "expected a regular executable"),
            (member("bin/node-alias", tarfile.SYMTYPE), "expected a regular executable"),
            (member("lib/gnunet", tarfile.SYMTYPE), "expected a real directory"),
            (member("bin/unrunnable", mode=0o644), "expected a regular executable"),
            (member("bin/gnunet-node"), "duplicate executable path"),
            (member("bin/extra/nested"), "unexpected nested executable path"),
        )
        with TemporaryDirectory() as temporary:
            archive = Path(temporary) / "node.tar.gz"
            for index, (invalid, error) in enumerate(cases):
                with self.subTest(path=invalid.name, kind=invalid.type):
                    with tarfile.open(archive, "w:gz") as bundle:
                        for entry in (member("bin/gnunet-node"), invalid):
                            bundle.addfile(entry, io.BytesIO(b"x") if entry.isfile() else None)
                    with self.assertRaisesRegex(ValueError, error):
                        archive_programs(archive, "FreeBSD")
                    with self.assertRaisesRegex(ValueError, error):
                        extract_tar(archive, Path(temporary) / str(index), "FreeBSD")

    def test_extracts_elf_programs_and_data_in_one_pass(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "node.tar.gz"
            files = {"bin/gnunet-node": b"executable", "share/gnunet/config.d/default.conf": b"config",
                     "lib/gnunet/libexec/gnunet-service-arm": b"service"}
            with tarfile.open(archive, "w:gz") as bundle:
                for path, data in files.items():
                    entry = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{path}")
                    entry.mode = 0o644 if path.startswith("share/") else 0o755
                    entry.size = len(data)
                    bundle.addfile(entry, io.BytesIO(data))
            output = root / "installed"
            programs = extract_tar(archive, output, "Linux")
            self.assertEqual(programs, {"bin/gnunet-node", "lib/gnunet/libexec/gnunet-service-arm"})
            self.assertEqual(programs, archive_programs(archive, "Linux"))
            for path, data in files.items():
                self.assertEqual((output / ARCHIVE_ROOT / path).read_bytes(), data)

    @unittest.skipUnless(os.name == "posix", "requires POSIX executable file modes")
    def test_rejects_failed_traces_even_when_ldd_exits_successfully(self):
        with TemporaryDirectory() as temporary:
            prefix = Path(temporary)
            (prefix / "bin").mkdir()
            (prefix / "bin/gnunet-node").touch(mode=0o755)
            cases = (
                ("FreeBSD", "libmissing.so.1\tnot found\n", "", "unresolved shared object.*libmissing.so.1"),
                ("FreeBSD", "[vdso]\tnot found\n", "", "unresolved shared object.*vdso"),
                ("FreeBSD", "[vdso]\t[vdso]\n", "", "ldd returned no shared objects"),
                ("Linux", "libmissing.so.1 => not found\n", "", "unresolved shared object.*libmissing.so.1"),
                ("Linux", "not a dynamic executable\n", "", "unresolved shared object"),
                ("Linux", "linux-vdso.so.1 (0x7fffd)\n", "", "ldd returned no shared objects"),
                ("Linux", "", "version not found\n", "ldd reported.*version not found"),
            )
            for system, stdout, stderr, error in cases:
                with self.subTest(system=system, stdout=stdout, stderr=stderr):
                    trace = subprocess.CompletedProcess([], 0, stdout, stderr)
                    with (patch.object(elf_runtime.subprocess, "run", return_value=trace),
                          self.assertRaisesRegex(RuntimeError, error)):
                        elf_runtime.observe(prefix, system)
