"""Observe a short-lived Linux process, with its one expected helper if any."""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import platform
import signal
import sys

from linux_images import Images


# Linux UAPI: include/uapi/linux/ptrace.h and include/uapi/asm-generic/siginfo.h.
TRACEME, CONT = 0, 7
SETOPTIONS, GETEVENTMSG, GETSIGINFO = 0x4200, 0x4201, 0x4202
FORK, VFORK, CLONE, EXEC, EXIT = 1, 2, 3, 4, 6
EXITKILL = 1 << 20
SET_PDEATHSIG = 1
WAIT_ALL = 0x40000000  # wait for all tracees, including inherited tracees
EVENT_LIMIT = 64


class _Sender(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_int), ("uid", ctypes.c_uint)]


class _SignalFields(ctypes.Union):
    # Match the pointer alignment of the generic siginfo_t payload union.
    _fields_ = [("sender", _Sender), ("alignment", ctypes.c_void_p)]


class _SignalHeader(ctypes.Structure):
    _fields_ = [("signo", ctypes.c_int), ("errno", ctypes.c_int),
                ("code", ctypes.c_int), ("fields", _SignalFields)]


class Ptrace:
    def __init__(self):
        if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"}:
            raise ValueError("exec image observation requires Linux x86-64 or AArch64")
        libc = ctypes.CDLL(None, use_errno=True)
        self._call = libc.ptrace
        self._call.argtypes = (ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        self._call.restype = ctypes.c_long
        self._prctl = libc.prctl
        self._prctl.argtypes = (ctypes.c_int,)
        self._prctl.restype = ctypes.c_int

    def call(self, request, pid=0, data=None):
        if self._call(request, pid, None, data) == -1:
            code = ctypes.get_errno()
            raise OSError(code, f"ptrace {request:#x}: {os.strerror(code)}")

    def follow(self, pid):
        mask = EXITKILL | sum(1 << event for event in (FORK, VFORK, CLONE, EXEC, EXIT))
        self.call(SETOPTIONS, pid, mask)

    def follow_parent_death(self, parent):
        args = tuple(map(ctypes.c_ulong, (signal.SIGKILL, 0, 0, 0)))
        if self._prctl(SET_PDEATHSIG, *args) == -1:
            code = ctypes.get_errno()
            raise OSError(code, f"prctl PR_SET_PDEATHSIG: {os.strerror(code)}")
        if os.getppid() != parent:
            os._exit(126)

    def resume(self, pid, delivery=0):
        self.call(CONT, pid, delivery)

    def message(self, pid):
        value = ctypes.c_ulong()
        self.call(GETEVENTMSG, pid, ctypes.byref(value))
        return value.value

    def term_sender(self, pid):
        buffer = ctypes.create_string_buffer(128)
        self.call(GETSIGINFO, pid, buffer)
        header = _SignalHeader.from_buffer(buffer)
        if header.signo != signal.SIGTERM:
            raise ValueError("SIGTERM event has different siginfo")
        return header.fields.sender.pid if header.code == 0 else None  # SI_USER (kill)


@dataclass
class Actor:
    program: Path
    images: dict = field(default_factory=dict)
    termination: int | None = None

    def capture(self, phase, pid, images):
        if phase in self.images:
            raise ValueError(f"repeated {phase} event for {self.program}")
        self.images[phase] = images.capture_stopped(pid, self.program, with_argv=phase == "executed")

    def record(self, pid):
        return {"pid": pid, "program": str(self.program), "images": self.images,
                "exit_code": self.termination}


def observe(api, images, caller, caller_path, helper_path, wait=os.waitpid):
    """Wait for exec and exit stops; the supervisor is the only process waiter."""
    actors = {caller: Actor(caller_path)}
    stopped_early, newborn, helper = None, None, None
    terms = []
    api.resume(caller)
    for _ in range(EVENT_LIMIT):
        pid, status = wait(-1, WAIT_ALL)
        actor = actors.get(pid)
        if not os.WIFSTOPPED(status):
            if actor is None or "exiting" not in actor.images or actor.termination is not None:
                raise ValueError("unexpected tracee retirement")
            actor.termination = os.waitstatus_to_exitcode(status)
            if helper_path is not None and helper is None:
                raise ValueError("caller exited without launching the expected helper")
            if all(row.termination is not None for row in actors.values()):
                break
            continue

        delivery = (status >> 8) & 0xff  # Linux packs the ptrace event above the signal byte.
        event = status >> 16
        if actor is None:
            # The auto-attached child's SIGSTOP can arrive before the parent's
            # fork event. Leave it stopped until GETEVENTMSG binds its identity.
            if helper is not None or stopped_early is not None or event or delivery != signal.SIGSTOP:
                raise ValueError("unexpected tracee stop")
            stopped_early = pid
            continue
        if event:
            if delivery != signal.SIGTRAP or pid == newborn:
                raise ValueError("unexpected ptrace event stop")
            if event == EXEC:
                actor.capture("executed", pid, images)
            elif event in (FORK, VFORK):
                if (helper_path is None or pid != caller or helper is not None
                        or "executed" not in actor.images):
                    raise ValueError("expected exactly one fork by the original caller")
                helper = api.message(pid)
                if helper <= 0 or helper == caller or stopped_early not in (None, helper):
                    raise ValueError("fork does not match the owned child")
                actors[helper] = Actor(helper_path)
                actor.capture("launching_helper", pid, images)
                if stopped_early == helper:
                    api.resume(helper)
                else:
                    newborn = helper
            elif event == EXIT and "executed" in actor.images:
                actor.capture("exiting", pid, images)
            else:
                raise ValueError(f"unexpected ptrace event {event}")
            delivery = 0
        elif pid == newborn and delivery == signal.SIGSTOP:
            newborn = None
            delivery = 0
        elif delivery == signal.SIGTERM:
            terms.append({"pid": pid, "sender_pid": api.term_sender(pid)})
        elif delivery == signal.SIGSTOP:
            raise ValueError("unexpected SIGSTOP after launch")
        api.resume(pid, delivery)
    else:
        raise ValueError("exec trace exceeded the event bound")
    if helper_path is None:
        return actors[caller].record(caller)
    return {"schema": 1, "caller": actors[caller].record(caller),
            "helper": actors[helper].record(helper), "sigterm": terms}


def exec_caller(api, parent, argv):
    try:
        # EXITKILL cannot be installed until this child enters its initial stop.
        api.follow_parent_death(parent)
        api.call(TRACEME)
        os.kill(os.getpid(), signal.SIGSTOP)
        # Mirror Popen's restore_signals for the signals CPython ignores.
        for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
            if (signum := getattr(signal, name, None)) is not None:
                signal.signal(signum, signal.SIG_DFL)
        os.execve(argv[0], argv, os.environ)
    except BaseException as error:
        os.write(2, f"traced exec: {error}\n".encode(errors="replace"))
    finally:
        os._exit(126)


def retire_initial(api, caller):
    # Keep any terminal status pending while identifying the owned child. An
    # initial wait that already reaped it must never signal a reused PID.
    try:
        outcome = os.waitid(os.P_PID, caller, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return
    if outcome is None or outcome.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
        os.kill(caller, signal.SIGKILL)
    while True:
        _, status = os.waitpid(caller, 0)
        if not os.WIFSTOPPED(status):
            return
        # Follow may have installed TRACEEXIT before the interruption reached
        # Python. Retire that stop if the kernel still holds the dying child.
        try:
            api.resume(caller, signal.SIGKILL)
        except ProcessLookupError:
            pass


def launch(api, images, argv, helper):
    parent = os.getpid()
    caller = os.fork()
    if caller == 0:
        exec_caller(api, parent, argv)
    try:
        _, status = os.waitpid(caller, 0)
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGSTOP:
            raise ValueError("caller did not enter its initial trace stop")
        api.follow(caller)
    except BaseException as error:
        try:
            retire_initial(api, caller)
        except OSError as cleanup_error:
            error.add_note(f"retiring initial tracee: {cleanup_error}")
        raise
    # From this point EXITKILL also retires stopped tracees if the supervising
    # comparison times out, interrupts, or rejects a trace.
    return observe(api, images, caller, Path(argv[0]), helper)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--helper", type=Path)
    mode.add_argument("--single-receipt", type=Path,
                      help="retain this actor's receipt and reuse the existing image store")
    parser.add_argument("--observe-only", action="store_true", help="record image digests without copying files")
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not argv or not Path(argv[0]).is_absolute() or (args.helper and not args.helper.is_absolute()):
        parser.error("caller and helper must be named by their absolute executable paths")
    if args.observe_only and args.helper is None:
        parser.error("--observe-only requires --helper")
    try:
        api = Ptrace()
        if args.helper is not None:
            args.output.mkdir(mode=0o700)
        images = Images(args.output, reuse=args.helper is None, retain=not args.observe_only)
        result = launch(api, images, argv, args.helper)
        receipt = args.single_receipt or args.output / "processes.json"
        with receipt.open("x") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
        if args.helper is not None:
            return 0 if result["caller"]["exit_code"] == 0 else 1
        code = result["exit_code"]
        return code if code >= 0 else 128 - code
    except (OSError, ValueError) as error:
        print(f"exec trace: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
