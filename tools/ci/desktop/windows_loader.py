"""Observe the native loader without continuing into a PE entry point."""

import ctypes as C
from ctypes import wintypes as W
import time


class StartupInfo(C.Structure):
    _fields_ = [("cb", W.DWORD), ("reserved", W.LPWSTR), ("desktop", W.LPWSTR), ("title", W.LPWSTR),
                ("x", W.DWORD), ("y", W.DWORD), ("width", W.DWORD), ("height", W.DWORD),
                ("columns", W.DWORD), ("rows", W.DWORD), ("fill", W.DWORD), ("flags", W.DWORD),
                ("show", W.WORD), ("reserved_size", W.WORD), ("reserved_bytes", C.c_void_p),
                ("stdin", W.HANDLE), ("stdout", W.HANDLE), ("stderr", W.HANDLE)]


class ProcessInfo(C.Structure):
    _fields_ = [("process", W.HANDLE), ("thread", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]


class ExceptionRecord(C.Structure):
    _fields_ = [("code", W.DWORD), ("flags", W.DWORD), ("nested", C.c_void_p), ("address", C.c_void_p),
                ("parameter_count", W.DWORD), ("parameters", C.c_size_t * 15)]


class ExceptionInfo(C.Structure):
    _fields_ = [("record", ExceptionRecord), ("first_chance", W.DWORD)]


class EventInfo(C.Union):
    # EXCEPTION_DEBUG_INFO is the largest DEBUG_EVENT union arm. The CREATE_PROCESS
    # and LOAD_DLL arms both begin with the debugger-owned image file handle.
    _fields_ = [("exception", ExceptionInfo), ("file", W.HANDLE), ("exit_code", W.DWORD)]


class Event(C.Structure):
    _fields_ = [("code", W.DWORD), ("pid", W.DWORD), ("tid", W.DWORD), ("info", EventInfo)]


EXCEPTION, CREATE_PROCESS, EXIT_PROCESS, LOAD_DLL, RIP = 1, 3, 5, 6, 9
EXCEPTION_BREAKPOINT = 0x80000003
DBG_CONTINUE = 0x00010002
DEBUG_ONLY_THIS_PROCESS = 0x00000002
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
SEM_FAILCRITICALERRORS = 0x0001
SEM_NOGPFAULTERRORBOX = 0x0002
ERROR_SEM_TIMEOUT = 121
LOADER_TIMEOUT_SECONDS = 10


class Loader:
    def __init__(self):
        api = C.WinDLL("kernel32", use_last_error=True)

        def bind(name, result, *arguments):
            function = getattr(api, name)
            function.restype = result
            function.argtypes = arguments
            return function

        self.create = bind("CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p,
                           W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR, C.POINTER(StartupInfo), C.POINTER(ProcessInfo))
        self.wait = bind("WaitForDebugEventEx", W.BOOL, C.POINTER(Event), W.DWORD)
        self.resume = bind("ContinueDebugEvent", W.BOOL, W.DWORD, W.DWORD, W.DWORD)
        self.terminate = bind("TerminateProcess", W.BOOL, W.HANDLE, W.UINT)
        self.close = bind("CloseHandle", W.BOOL, W.HANDLE)
        self.error_mode = bind("SetErrorMode", W.UINT, W.UINT)
        self.machine = bind("IsWow64Process2", W.BOOL, W.HANDLE, C.POINTER(W.WORD), C.POINTER(W.WORD))

    def observe(self, executable, cwd, env):
        startup = StartupInfo(cb=C.sizeof(StartupInfo))
        child = ProcessInfo()
        options = DEBUG_ONLY_THIS_PROCESS | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
        block = C.create_unicode_buffer("\0".join(f"{key}={env[key]}" for key in sorted(env, key=str.upper)) + "\0")
        previous_mode = self.error_mode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)
        try:
            if not self.create(str(executable), None, None, None, False, options, block, str(cwd),
                               C.byref(startup), C.byref(child)):
                raise C.WinError(C.get_last_error())
        finally:
            self.error_mode(previous_mode)

        session = DebugSession(self, child)
        try:
            machine, native = W.WORD(), W.WORD()
            if not self.machine(child.process, C.byref(machine), C.byref(native)):
                raise C.WinError(C.get_last_error())
            if machine.value:
                raise RuntimeError(f"process machine 0x{machine.value:04x} is emulated on 0x{native.value:04x}")
            return session.imports()
        finally:
            session.close()


class DebugSession:
    def __init__(self, loader, child):
        self.loader = loader
        self.child = child
        self.event = None
        self.exited = False

    def receive(self, deadline):
        event = Event()
        milliseconds = max(0, int(1000 * (deadline - time.monotonic())))
        if not self.loader.wait(C.byref(event), milliseconds):
            error = C.get_last_error()
            if error == ERROR_SEM_TIMEOUT:
                raise TimeoutError("the Windows loader did not reach its expected debug event")
            raise C.WinError(error)
        self.event = event
        if event.code in (CREATE_PROCESS, LOAD_DLL) and event.info.file:
            self.loader.close(event.info.file)
        if event.pid != self.child.pid:
            raise RuntimeError("unexpected process in the loader's debug session")
        self.exited = event.code == EXIT_PROCESS
        return event

    def acknowledge(self):
        event = self.event
        if not self.loader.resume(event.pid, event.tid, DBG_CONTINUE):
            raise C.WinError(C.get_last_error())
        self.event = None

    def imports(self):
        deadline = time.monotonic() + LOADER_TIMEOUT_SECONDS
        created = False
        libraries = 0
        while time.monotonic() < deadline:
            event = self.receive(deadline)
            if event.code == CREATE_PROCESS:
                created = True
            elif event.code == LOAD_DLL:
                libraries += 1
            elif event.code == EXCEPTION:
                info = event.info.exception
                # The initial breakpoint follows static imports and precedes DLL
                # initialization. Ownership of the suspended event stays with close().
                if created and libraries and info.first_chance and info.record.code == EXCEPTION_BREAKPOINT:
                    return libraries
                raise RuntimeError(f"loader exception 0x{info.record.code:08x} before the initial breakpoint")
            elif event.code == EXIT_PROCESS:
                raise RuntimeError(f"process exited with 0x{event.info.exit_code:08x} before resolving static imports")
            elif event.code == RIP:
                raise RuntimeError("Windows reported a debugging error before resolving static imports")
            self.acknowledge()
        raise TimeoutError("the Windows loader did not reach its initial breakpoint")

    def close(self):
        try:
            # Never acknowledge the initial breakpoint of a live process unless
            # the OS has accepted its termination. A still-pending debuggee is
            # killed by Windows when the dedicated foreground probe exits.
            if not self.exited and not self.loader.terminate(self.child.process, 0):
                raise C.WinError(C.get_last_error())
            deadline = time.monotonic() + LOADER_TIMEOUT_SECONDS
            if self.event is not None:
                self.acknowledge()
            while not self.exited and time.monotonic() < deadline:
                self.receive(deadline)
                self.acknowledge()
            if not self.exited:
                raise TimeoutError("Windows did not report termination of the loader probe")
        finally:
            self.loader.close(self.child.thread)
            self.loader.close(self.child.process)
