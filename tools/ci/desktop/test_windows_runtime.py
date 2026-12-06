"""Check that Windows runtime evidence stops at the initial breakpoint."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

import windows_loader as debug
import windows_runtime
from package_layout import ARCHIVE_ROOT, archive_programs


class Events:
    def __init__(self, *rows):
        self.rows = iter(rows)
        self.calls = []

    def wait(self, pointer, _timeout):
        code, data = next(self.rows)
        event = pointer._obj
        event.code, event.pid, event.tid = code, 42, code
        if code in (debug.CREATE_PROCESS, debug.LOAD_DLL):
            event.info.file = data
        elif code == debug.EXCEPTION:
            event.info.exception.record.code = data
            event.info.exception.first_chance = 1
        else:
            event.info.exit_code = data
        return True

    def resume(self, _pid, event, disposition):
        self.calls.append(("continue", event, disposition))
        return True

    def terminate(self, handle, code):
        self.calls.append(("terminate", handle, code))
        return True

    def close(self, handle):
        self.calls.append(("close", handle))
        return True


class LoaderTests(unittest.TestCase):
    def test_requests_termination_before_continuing_at_the_initial_breakpoint(self):
        api = Events((debug.CREATE_PROCESS, 11), (debug.LOAD_DLL, 12),
                     (debug.EXCEPTION, debug.EXCEPTION_BREAKPOINT), (debug.EXIT_PROCESS, 0))
        session = debug.DebugSession(api, debug.ProcessInfo(process=5, thread=6, pid=42))
        try:
            self.assertEqual(session.imports(), 1)
        finally:
            session.close()
        self.assertEqual(api.calls, [
            ("close", 11), ("continue", debug.CREATE_PROCESS, debug.DBG_CONTINUE),
            ("close", 12), ("continue", debug.LOAD_DLL, debug.DBG_CONTINUE),
            ("terminate", 5, 0), ("continue", debug.EXCEPTION, debug.DBG_CONTINUE),
            ("continue", debug.EXIT_PROCESS, debug.DBG_CONTINUE), ("close", 6), ("close", 5),
        ])

    def test_exit_before_breakpoint_reports_unresolved_import(self):
        api = Events((debug.CREATE_PROCESS, 11), (debug.LOAD_DLL, 12), (debug.EXIT_PROCESS, 0xC0000139))
        session = debug.DebugSession(api, debug.ProcessInfo(process=5, thread=6, pid=42))
        try:
            with self.assertRaisesRegex(RuntimeError, "0xc0000139 before resolving static imports"):
                session.imports()
        finally:
            session.close()
        self.assertFalse(any(call[0] == "terminate" for call in api.calls))
        self.assertEqual(api.calls[-3:], [
            ("continue", debug.EXIT_PROCESS, debug.DBG_CONTINUE), ("close", 6), ("close", 5),
        ])

    def test_evidence_must_cover_every_program_in_the_archive(self):
        with TemporaryDirectory() as scratch:
            archive = Path(scratch) / "node.zip"
            programs = {"bin/gnunet-node.exe": 3, "bin/gnunet-arm.exe": 3,
                        "lib/gnunet/libexec/gnunet-service-arm.exe": 4}
            with ZipFile(archive, "w") as bundle:
                for path in [*programs, "bin/bundled.dll", "share/gnunet/config.d/elsewhere.exe"]:
                    bundle.writestr(f"{ARCHIVE_ROOT}/{path}", b"fixture")
            expected = archive_programs(archive, "Windows")
            self.assertEqual(expected, programs.keys())
            self.assertEqual(windows_runtime.validate([programs], "probe", expected), 3)
            omitted = {path: count for path, count in programs.items() if path != "bin/gnunet-arm.exe"}
            with self.assertRaisesRegex(ValueError, "do not cover"):
                windows_runtime.validate([omitted], "probe", expected)
            with self.assertRaisesRegex(ValueError, "invalid Windows runtime imports"):
                windows_runtime.validate([{**programs, "bin/gnunet-arm.exe": True}], "probe", expected)

    @unittest.skipUnless(os.name == "nt", "requires the native Windows debugger")
    def test_windows_loader_initializes_imports_for_a_system_executable(self):
        with TemporaryDirectory() as scratch:
            program = Path(os.environ["SystemRoot"]) / "System32/where.exe"
            self.assertGreater(debug.Loader().observe(program, Path(scratch), os.environ), 0)


if __name__ == "__main__":
    unittest.main()
