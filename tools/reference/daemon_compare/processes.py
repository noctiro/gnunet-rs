"""Own native comparison processes, their I/O, and observations through retirement."""
from contextlib import contextmanager
import errno
import hashlib
import os
import pty
import select
import signal
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path
from typing import NamedTuple

from build_reference import sha256 as digest
from .unix_credentials import peer_credentials


def artifact(path, output):
    return {"path": path.relative_to(output).as_posix(), "sha256": digest(path)}


@contextmanager
def command_input(path: Path | None, output: Path, row):
    if path is None:
        yield subprocess.DEVNULL
        return

    path = path.resolve(strict=True)
    root = output.resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("command stdin must be a regular file under the harness output")

    def open_input(path, flags):
        return os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW)

    with open(path, "rb", opener=open_input) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("command stdin must be a regular file under the harness output")
        os.set_blocking(stream.fileno(), True)
        row["stdin"] = {"path": path.relative_to(root).as_posix(),
                        "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
        stream.seek(0)
        yield stream


def private_environment(runtime, *, empty_path=False):
    """Isolate configuration, loader and activation settings for each run."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GNUNET_", "XDG_", "LD_", "DYLD_", "LTDL_", "LISTEN_"))}
    for key, name in (("HOME", "home"), ("GNUNET_BASE_CONFIG", "config"),
                      ("XDG_CONFIG_HOME", "xdg-config"), ("XDG_DATA_HOME", "xdg-data"),
                      ("XDG_CACHE_HOME", "xdg-cache"), ("XDG_RUNTIME_DIR", "xdg-run")):
        folder = runtime / name
        folder.mkdir(mode=0o700)
        env[key] = str(folder)
    if empty_path:
        empty = runtime / "empty-bin"
        empty.mkdir(mode=0o700)
        env["PATH"] = str(empty)
    return {**env, "LC_ALL": "C"}


def signal_owned(process, signum, *, group=True):
    try:
        (os.killpg if group else os.kill)(process.pid, signum)
    except ProcessLookupError:
        # The target exited before the signal. The caller still reaps the child.
        return False
    return True


class CommandLogs(NamedTuple):
    stdout: Path
    stderr: Path


class Harness:
    def __init__(self, output, env, images=None, *, report=None):
        self.output = output
        self.env = env
        self.commands = []
        self.checks = []
        self.services = []
        self.cleanup_errors = []
        self.probes = []
        self.diagnostics = {"commands": [], "checks": [], "probes": []}
        self.configurations = {}
        self.serial = 0
        self.images = images
        if report is not None:
            report.update(commands=self.commands, checks=self.checks, cleanup_errors=self.cleanup_errors)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, _value, _traceback):
        self.cleanup(reverse=True)
        if exc_type is None and self.cleanup_errors:
            raise RuntimeError("daemon process cleanup failed; see cleanup_errors")

    def record_configuration(self, path, *, copy_to=None):
        if copy_to is not None:
            shutil.copyfile(path, copy_to)
        entry = artifact(path if copy_to is None else copy_to, self.output)
        self.configurations[str(path)] = entry
        return entry

    def check(self, name, condition, detail=None, diagnostic=False):
        row = {"name": name, "passed": bool(condition)}
        if detail is not None:
            row["observation"] = detail
        (self.diagnostics["checks"] if diagnostic else self.checks).append(row)
        if not condition:
            raise ValueError("actual observation failed: " + name)

    def command(self, name, argv, expected=0, timeout=15, *, env=None):
        return self.command_logs(name, argv, expected, timeout, env=env).stdout.read_bytes()

    def command_logs(self, name, argv, expected=0, timeout=15, *, env=None, while_running=None,
                     stdin: Path | None = None):
        """Capture a bounded command, leaving its exit uninterpreted when expected is None."""
        # Normal one-shot clients are owned just like daemons. An interruption
        # must leave them visible to the enclosing suite's actual cleanup.
        started = time.monotonic()
        owned = self.start(name, argv, env=env, one_shot=True, stdin=stdin)
        process, row = owned["process"], owned["row"]
        timed_out = False
        try:
            deadline = started + timeout
            if while_running is not None:
                while_running(process, deadline)
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            signal_owned(process, signal.SIGKILL)
            code = process.wait(timeout=5)
        except BaseException as error:
            row["interrupted"] = type(error).__name__ + ": " + str(error)
            raise
        finally:
            row.update(timed_out=timed_out, elapsed_seconds=round(time.monotonic() - started, 6))
            if process.poll() is not None:
                self.close_logs(owned)
        if expected is not None:
            self.check(name + "-exit", code == expected and not timed_out, {"actual": code, "expected": expected})
        return CommandLogs(owned["out_path"], owned["err_path"])

    def start(self, name, argv, watch=False, diagnostic=False, pass_fds=(), env=None, one_shot=False,
              *, stdin: Path | None = None, cwd: Path | None = None, manages_children: bool = False):
        """Give a process that manages its own children sole receipt of a graceful stop."""
        self.serial += 1
        stem = f"{self.serial:02d}-{name}"
        out, err = self.output / (stem + ".stdout"), self.output / (stem + ".stderr")
        row = {"name": name, "argv": [str(arg) for arg in argv],
               "stdout": out.name, "stderr": err.name, "owned_process_group": True,
               "diagnostic": diagnostic, "one_shot": one_shot}
        if cwd is not None:
            row["cwd"] = str(cwd)
        for flag, value in zip(row["argv"][1:], row["argv"][2:]):
            if flag == "-c" and value in self.configurations:
                row["configuration"] = self.configurations[value]
                break
        if pass_fds:
            row["inherited_fds"] = list(pass_fds)
        owned = {"process": None, "row": row, "stdout": None, "stderr": None,
                 "master": None, "slave": None, "pending": b"", "out_path": out, "err_path": err,
                 "manages_children": manages_children}
        # Register resources before launch. Handled signals record at most one
        # pending intent per kind until Popen has returned and ownership is set.
        # No blocked signal mask is inherited by the exec child.
        self.services.append(owned)
        (self.diagnostics["commands"] if diagnostic else self.commands).append(row)
        previous, pending = {}, {}
        original = None

        def defer(signum, frame):
            pending.setdefault(signum, frame)

        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                handler = signal.getsignal(signum)
                if callable(handler):
                    previous[signum] = handler
                    signal.signal(signum, defer)
            owned["stdout"] = out.open("wb")
            owned["stderr"] = err.open("wb")
            if watch:
                owned["master"], owned["slave"] = pty.openpty()
                child_stdout = owned["slave"]
            else:
                child_stdout = owned["stdout"]
            with command_input(stdin, self.output, row) as child_stdin:
                owned["process"] = subprocess.Popen(
                    argv, env=env if env is not None else self.env, stdin=child_stdin, cwd=cwd,
                    stdout=child_stdout, stderr=owned["stderr"],
                    start_new_session=True, pass_fds=tuple(pass_fds))
            row["pid"] = owned["process"].pid
            if owned["slave"] is not None:
                os.close(owned["slave"])
                owned["slave"] = None
        except BaseException as error:
            original = error
            row["launch_failure"] = type(error).__name__ + ": " + str(error)
            # A log/PTY failure after creation must still retire the actual
            # child, without replacing the original launch/interruption cause.
            try:
                self.cleanup_owned(owned)
            except BaseException as cleanup:
                self.cleanup_error(owned, "launch-cleanup", cleanup)
        finally:
            if pending:
                row["deferred_signals"] = list(pending)
            for signum, handler in previous.items():
                try:
                    signal.signal(signum, handler)
                except BaseException as error:
                    self.cleanup_error(owned, "restore-signal-" + str(signum), error)
                    if original is None:
                        original = error
        if original is not None:
            raise original
        # The exact owned child is now in the enclosing cleanup registry.
        # main's SIGTERM handler raises InterruptedError; normal SIGINT raises
        # KeyboardInterrupt. SIG_DFL/SIG_IGN were never replaced here.
        for signum, frame in pending.items():
            previous[signum](signum, frame)
        return owned

    @staticmethod
    def _request_stop(owned):
        # Escalation still targets the whole group. During graceful shutdown,
        # a manager must be able to order its own pipe closure and child stop.
        return signal_owned(owned["process"], signal.SIGTERM, group=not owned["manages_children"])

    def finish(self, owned, expected=0, *, require_stop=False, timeout=10):
        process = owned["process"]
        if "ready_images" in owned["row"]:
            self.capture_images(owned, "pre_stop_images")
        if process.poll() is None and self._request_stop(owned):
            owned["row"]["stop_signal"] = "SIGTERM"
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            signal_owned(process, signal.SIGKILL)
            code = process.wait(timeout=5)
            owned["row"]["forced_kill"] = True
        self.close_logs(owned)
        if expected is not None:
            self.check(owned["row"]["name"] + "-graceful-exit", code == expected and not owned["row"].get("forced_kill"), {"actual": code, "expected": expected})
        if require_stop:
            self.check(owned["row"]["name"] + "-stopped-on-request", owned["row"].get("stop_signal") == "SIGTERM")
        return code

    def cleanup_error(self, owned, phase, error):
        self.cleanup_errors.append({"name": owned["row"]["name"], "phase": phase,
                                    "error": type(error).__name__ + ": " + str(error)})

    def close_logs(self, owned):
        failures_before = len(self.cleanup_errors)

        def attempt(phase, operation):
            try:
                return True, operation()
            except BaseException as error:
                self.cleanup_error(owned, phase, error)
                return False, None

        def drain():
            while select.select([owned["master"]], [], [], 0)[0]:
                try:
                    data = os.read(owned["master"], 4096)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                owned["stdout"].write(data)

        if owned["master"] is not None:
            attempt("pty-drain", drain)
            if attempt("pty-close", lambda: os.close(owned["master"]))[0]:
                owned["master"] = None
        if owned["slave"] is not None:
            if attempt("slave-close", lambda: os.close(owned["slave"]))[0]:
                owned["slave"] = None
        for label in ("stdout", "stderr"):
            stream = owned[label]
            if stream is not None:
                if not stream.closed:
                    attempt(label + "-close", stream.close)
                ok, value = attempt(label + "-digest", lambda: digest(owned["out_path" if label == "stdout" else "err_path"]))
                if ok:
                    key = label + "_sha256"
                    if owned["row"].setdefault(key, value) != value:
                        self.cleanup_error(owned, label + "-digest", ValueError("retained log changed"))
        if owned["process"] is not None:
            ok, value = attempt("exit-observation", owned["process"].poll)
            if ok:
                owned["row"]["exit_code"] = value
        if len(self.cleanup_errors) != failures_before:
            raise RuntimeError("owned log finalization failed; see independent cleanup_errors")

    def cleanup_owned(self, owned):
        def attempt(phase, operation):
            try:
                return True, operation()
            except BaseException as error:
                self.cleanup_error(owned, phase, error)
                return False, None

        process = owned["process"]
        if process is not None:
            ok, code = attempt("poll", process.poll)
            if not ok or code is None:
                attempt("SIGTERM", lambda: self._request_stop(owned))
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    attempt("SIGKILL", lambda: signal_owned(process, signal.SIGKILL))
                    owned["row"]["forced_cleanup"] = True
                    attempt("reap-after-kill", lambda: process.wait(timeout=5))
                except BaseException as error:
                    self.cleanup_error(owned, "wait-after-term", error)
                    attempt("SIGKILL", lambda: signal_owned(process, signal.SIGKILL))
                    owned["row"]["forced_cleanup"] = True
                    attempt("reap-after-wait-error", lambda: process.wait(timeout=5))
        # close_logs attempts each PTY/log/digest independently before raising.
        # Its original failures are already retained individually.
        try:
            self.close_logs(owned)
        except BaseException as error:
            self.cleanup_error(owned, "close-logs", error)

    def cleanup(self, *, reverse=False):
        processes = reversed(self.services) if reverse else self.services
        for owned in processes:
            try:
                self.cleanup_owned(owned)
            except BaseException as error:
                self.cleanup_error(owned, "owned-cleanup", error)

    def capture_images(self, owned, phase):
        row = owned["row"]
        if self.images is None or row["diagnostic"]:
            return
        try:
            row[phase] = self.images.capture(owned["process"], row["argv"][0])
        except (OSError, ValueError) as error:
            row[phase] = {"unavailable": str(error)}

    def retain_bytes(self, name, data):
        target = self.output / name
        with target.open("xb") as stream:
            stream.write(data)
        return artifact(target, self.output)

    def configurations_unchanged(self):
        return all(digest(original) == digest(self.output / ref["path"]) == ref["sha256"]
                   for original, ref in self.configurations.items())

    def image_coverage(self, participants, normal_passed):
        # A passing behavior run may lack mapped-file proof. Keep the image
        # qualification explicit and scope it to actual long-lived actors.
        coverage = {"status": "not-requested"}
        if self.images is None:
            return coverage
        staged = {row["snapshot"]: row["sha256"] for row in participants.values()}
        observed, uncovered, errors, checked = [], [], [], {}
        for row in self.commands:
            command = row["stdout"]
            if row["one_shot"]:
                uncovered.append(command)
                continue
            try:
                ready, final = row.get("ready_images", {}), row.get("pre_stop_images", {})
                if "binary" not in ready or "binary" not in final:
                    raise ValueError("missing live image snapshot")
                if ready != final:
                    raise ValueError("mapped images changed between observations")
                if staged.get(row["argv"][0]) != ready["binary"]["sha256"]:
                    raise ValueError("mapped executable differs from the staged actor")
                binary, *dependencies = [entry["artifact"] for entry in ready["mapped_files"]]
                loaded = {ref["path"]: ref["sha256"] for ref in dependencies}
                if binary != ready["binary"] or loaded != ready["loaded_files"]:
                    raise ValueError("mapped-file inventory disagrees with retained artifacts")
                if (type(row.get("exit_code")) is not int or row["exit_code"] != 0
                        or row.get("forced_kill") or row.get("forced_cleanup")
                        or row.get("launch_failure")):
                    raise ValueError("missing normal actor exit")
                for path, expected in {**loaded, binary["path"]: binary["sha256"]}.items():
                    if path not in checked:
                        checked[path] = digest(self.output / path)
                    if checked[path] != expected:
                        raise ValueError("retained mapped-file bytes changed")
            except (OSError, ValueError) as error:
                errors.append({"stdout": command, "reason": str(error)})
            else:
                observed.append(command)
        return {
            "status": "matched-long-lived-actors" if normal_passed and observed and not errors else "incomplete",
            "matched_long_lived": observed,
            "unobserved_one_shot": uncovered,
            "excluded_diagnostic": [row["stdout"] for row in self.diagnostics["commands"]],
            "failures": errors,
        }

    def ready(self, owned, path, stdout_line=None, *, verify_owner=False, capture=True, interval=.02):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if owned["process"].poll() is not None:
                raise ValueError("service exited before readiness: " + owned["row"]["name"])
            initialized = stdout_line is None
            if stdout_line is not None:
                # Read only a bounded prefix of this exact owned child's log.
                # The normal Rust SERVICE flushes this line after initialization.
                with owned["out_path"].open("rb") as stream:
                    observed = stream.read(16_385)
                if len(observed) > 16_384:
                    raise ValueError("service readiness stdout limit exceeded")
                initialized = stdout_line in observed.splitlines(keepends=True)
            if path.exists() and initialized:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(.1)
                    try:
                        probe.connect(str(path))
                    except (ConnectionRefusedError, FileNotFoundError, socket.timeout):
                        time.sleep(interval)
                        continue
                    if verify_owner:
                        pid, uid, _ = peer_credentials(probe)
                        self.check(owned["row"]["name"] + "-owns-listener",
                                   pid == owned["process"].pid and uid == os.geteuid(), {"pid": pid, "uid": uid})
                if stdout_line is not None:
                    self.check(owned["row"]["name"] + "-initialized-stdout", True, {"owned_pid": owned["process"].pid, "line": stdout_line.decode().rstrip("\n")}, diagnostic=owned["row"]["diagnostic"])
                self.check(owned["row"]["name"] + "-listening", True, diagnostic=owned["row"]["diagnostic"])
                if capture:
                    self.capture_images(owned, "ready_images")
                return
            time.sleep(interval)
        raise ValueError("service readiness deadline elapsed: " + owned["row"]["name"])

    def ready_owned_unix(self, owned, path, stdout_line=None, *, capture=True, interval=.02):
        self.ready(owned, path, stdout_line, verify_owner=True, capture=capture, interval=interval)

    def watch_line(self, owned, name, expected, timeout=5):
        return self.watch_choice(owned, name, (expected,), timeout=timeout)

    def watch_choice(self, owned, name, choices, timeout=5):
        """Consume one PTY line, rejecting any prefix outside the allowed lines."""
        deadline = time.monotonic() + timeout
        wires = {str(line).encode("ascii"): line for line in choices}
        while True:
            if b"\n" in owned["pending"]:
                line, owned["pending"] = owned["pending"].split(b"\n", 1)
                wire = line.removesuffix(b"\r")
                self.check(name, wire in wires, {"actual_line": line.decode(errors="replace"),
                                                 "expected": choices[0] if len(choices) == 1 else choices})
                return wires[wire]
            if not any((wire + b"\r").startswith(owned["pending"]) for wire in wires):
                raise ValueError(f"{name}: unexpected or oversized notification")
            # A one-shot producer may already have exited with a complete
            # line still buffered in the PTY. Drain it before interpreting EOF.
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([owned["master"]], [], [], remaining)[0]:
                raise TimeoutError(f"{name}: notification deadline elapsed")
            try:
                chunk = os.read(owned["master"], 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    raise ValueError(f"{name}: terminal closed before notification") from error
                raise
            if not chunk:
                raise ValueError(f"{name}: terminal reached EOF before notification")
            owned["stdout"].write(chunk)
            owned["stdout"].flush()
            owned["pending"] += chunk
