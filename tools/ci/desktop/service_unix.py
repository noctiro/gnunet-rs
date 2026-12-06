#!/usr/bin/env python3
"""Exercise one Unix service recipe from a candidate archive on a disposable runner."""

import argparse
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
import grp
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time


READY = re.compile(r"READY ([0-9a-f]{64}) tcp=none udp=none")
CONFIG = Path(__file__).with_name("probe.conf")
SERVICE_DIR = Path("share/gnunet/service")


@dataclass(frozen=True)
class Service:
    start: Callable[[], None]
    check_running: Callable[[], None]
    stop: Callable[[], None]
    records: Callable[[], list[str]]
    ipc: Path


def command(*args, capture=False, check=True):
    return subprocess.run(args, text=True, check=check, timeout=50, capture_output=capture)


def wait_for(description, observe):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if result := observe():
            return result
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {description}")


def private(path, account):
    path.mkdir(mode=0o700)
    os.chown(path, account.pw_uid, account.pw_gid)


def substitute(source, replacements):
    for original, replacement in replacements.items():
        if source.count(original) != 1:
            raise ValueError(f"expected one installed recipe field: {original!r}")
        source = source.replace(original, str(replacement), 1)
    return source


@contextmanager
def installed(path, body, mode):
    stream = path.open("xb")
    try:
        with stream:
            stream.write(body)
        path.chmod(mode)
        yield
    finally:
        path.unlink()


@contextmanager
def systemd(prefix, work, config, bootstrap, account):
    name = f"{work.name}.service"
    target = Path("/run/systemd/system") / name
    state = Path("/var/lib") / work.name
    ipc = Path("/run") / work.name
    if state.exists() or ipc.exists():
        raise FileExistsError("systemd directories for the candidate already exist")
    recipe = substitute((prefix / SERVICE_DIR / "gnunet-node.service").read_text(), {
        "User=gnunet\n": f"User={account.pw_name}\n",
        "Group=gnunet\n": f"Group={grp.getgrgid(account.pw_gid).gr_name}\n",
        "StateDirectory=gnunet-node\n": f"StateDirectory={state.name}\n",
        "RuntimeDirectory=gnunet-node\n": f"RuntimeDirectory={ipc.name}\n",
        "/usr/local/bin/gnunet-node": prefix / "bin/gnunet-node",
        "/usr/local/share/gnunet": bootstrap,
        "--outbound-tcp\n": f"--outbound-tcp --no-dns --config {config}\n",
    })

    def start():
        command("systemctl", "start", name)

    def check_running():
        command("systemctl", "is-active", "--quiet", name)

    def stop():
        command("systemctl", "stop", name)
        values = command("systemctl", "show", name, "--value", "-p", "Result",
                         "-p", "ExecMainStatus", capture=True).stdout.splitlines()
        if sorted(values) != ["0", "success"]:
            raise RuntimeError(f"systemd reported an unsuccessful exit: {values!r}")

    def records():
        return command("journalctl", "--unit", name, "--output=cat", "--no-pager", "-n", "128",
                       capture=True).stdout.splitlines()

    # After a failed stop, keep the state available until the disposable runner ends.
    try:
        with installed(target, recipe.encode(), 0o644):
            command("systemctl", "daemon-reload")
            try:
                yield Service(start, check_running, stop, records, ipc)
            finally:
                command("systemctl", "stop", name)
                if state.exists():
                    shutil.rmtree(state)
    finally:
        command("systemctl", "daemon-reload")


def tail(path):
    try:
        with path.open("rb") as stream:
            size = stream.seek(0, os.SEEK_END)
            offset = max(0, size - 128 * 1024)
            stream.seek(offset)
            if offset:
                stream.readline(4096)
            return stream.read(128 * 1024).decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []


@contextmanager
def launchd(prefix, work, config, bootstrap, account):
    state, ipc = work / "state", work / "ipc"
    private(state, account)
    private(ipc, account)
    label = f"org.gnunet.{work.name}"
    output, errors = work / "stdout.log", work / "stderr.log"
    for log in (output, errors):
        log.touch(mode=0o600, exist_ok=False)
        os.chown(log, account.pw_uid, account.pw_gid)
    recipe = plistlib.loads((prefix / SERVICE_DIR / "org.gnunet.node.plist").read_bytes())
    args = recipe["ProgramArguments"]
    for original, replacement in {
        "/usr/local/bin/gnunet-node": prefix / "bin/gnunet-node",
        "/usr/local/share/gnunet": bootstrap,
        "/var/db/gnunet-node/state": state,
        "/var/db/gnunet-node/ipc": ipc,
    }.items():
        args[args.index(original)] = str(replacement)
    args.extend(("--no-dns", "--config", str(config)))
    recipe.update(Label=label, UserName=account.pw_name, GroupName=grp.getgrgid(account.pw_gid).gr_name,
                  ProgramArguments=args, StandardOutPath=str(output), StandardErrorPath=str(errors))
    target = work / f"{label}.plist"
    address = f"system/{label}"

    def start():
        command("launchctl", "bootstrap", "system", target)

    def stop():
        command("launchctl", "bootout", address)

    def check_running():
        command("launchctl", "print", address, capture=True)

    with installed(target, plistlib.dumps(recipe), 0o644):
        command("plutil", "-lint", target)
        try:
            yield Service(start, check_running, stop, lambda: tail(output), ipc)
        except BaseException:
            if command("launchctl", "print", address, capture=True, check=False).returncode == 0:
                stop()
            print("\n".join(tail(errors)), file=sys.stderr)
            raise


@contextmanager
def rc_d(prefix, work, config, bootstrap, account):
    state, ipc = work / "state", work / "ipc"
    private(state, account)
    private(ipc, account)
    name = work.name.replace("-", "_")
    target = Path("/usr/local/etc/rc.d") / name
    target.parent.mkdir(parents=True, exist_ok=True)
    pidfile = Path("/var/run") / f"{name}.pid"
    if pidfile.exists():
        raise FileExistsError(pidfile)
    recipe = substitute((prefix / SERVICE_DIR / "gnunet_node").read_text(), {
        "# PROVIDE: gnunet_node\n": f"# PROVIDE: {name}\n",
        "name=gnunet_node\n": f"name={name}\n",
        "rcvar=gnunet_node_enable\n": "rcvar=${name}_enable\n",
        '"${gnunet_node_enable:=NO}"': f'"${{{name}_enable:=NO}}"',
        '"${gnunet_node_args=--outbound-tcp}"': (
            f'"${{{name}_args=--outbound-tcp --no-dns --config {config}}}"'
        ),
        '$gnunet_node_args"': f'${name}_args"',
        "-T gnunet-node ": f"-T {name} ",
        "-u gnunet ": f"-u {account.pw_name} ",
        "/var/run/gnunet-node.pid": pidfile,
        "/usr/local/bin/gnunet-node": prefix / "bin/gnunet-node",
        "/usr/local/share/gnunet": bootstrap,
        "/var/db/gnunet-node/state": state,
        "/var/db/gnunet-node/ipc": ipc,
    })
    messages = re.compile(rf"\b{name}(?:\[\d+\])?: (.*)")

    def start():
        command("service", name, "onestart")

    def check_running():
        command("service", name, "onestatus")

    def stop():
        command("service", name, "onestop")
        if pidfile.exists():
            raise RuntimeError("rc.d supervisor left its PID file")

    def records():
        return [match[1] for line in tail(Path("/var/log/messages")) if (match := messages.search(line))]

    with installed(target, recipe.encode(), 0o555):
        try:
            yield Service(start, check_running, stop, records, ipc)
        finally:
            if pidfile.exists():
                command("service", name, "onestop")


def exercise(service):
    def events():
        return [line for line in service.records() if line.startswith(("READY ", "STOPPED"))]

    original = None
    expected = []
    for _ in range(2):
        service.start()
        try:
            def observe_ready():
                lines = events()
                return lines[len(expected)] if len(lines) > len(expected) else None

            line = wait_for("the new READY record", observe_ready)
            match = READY.fullmatch(line)
            if not match or match[1] == "0" * 64 or (original is not None and match[1] != original):
                raise RuntimeError(f"invalid service readiness or peer identity: {line!r}")
            service.check_running()
            if not (service.ipc / "pils").is_socket():
                raise RuntimeError("the ready service did not open its private PILS endpoint")
            original = match[1]
            print(line, flush=True)
        finally:
            service.stop()
        expected.extend((line, "STOPPED"))

        def observe_retirement():
            lines = events()
            return lines if len(lines) >= len(expected) else None

        observed = wait_for("the new STOPPED record", observe_retirement)
        if observed != expected:
            raise RuntimeError(f"unexpected service lifecycle records: {observed!r}")
        wait_for("retirement of the local endpoints",
                 lambda: not service.ipc.exists() or not any(service.ipc.iterdir()))
        print("STOPPED", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    options = parser.parse_args()
    platform = "freebsd" if sys.platform.startswith("freebsd") else sys.platform
    adapters = {"linux": (systemd, "nobody"), "darwin": (launchd, "_www"), "freebsd": (rc_d, "nobody")}
    if os.geteuid() != 0 or platform not in adapters:
        parser.error("requires root on a disposable Linux, macOS or FreeBSD runner")
    install, user = adapters[platform]
    account = pwd.getpwnam(user)
    if not account.pw_uid:
        raise ValueError("the candidate must run under an unprivileged account")
    with TemporaryDirectory(prefix="gnn-", dir=Path("/tmp").resolve()) as directory:
        work = Path(directory)
        work.chmod(0o755)
        with tarfile.open(options.archive, "r:gz") as bundle:
            bundle.extractall(work, filter="data")
        prefix = work / "gnunet-node"
        config = work / "offline.conf"
        shutil.copyfile(CONFIG, config)
        config.chmod(0o644)
        # The CLI bootstrap option takes precedence over the configuration switch.
        bootstrap = work / "bootstrap"
        for path in (bootstrap, bootstrap / "hellos"):
            path.mkdir()
            path.chmod(0o755)
        print("Probing service lifecycle with an empty HELLO directory and DNS disabled", flush=True)
        with install(prefix, work, config, bootstrap, account) as service:
            try:
                exercise(service)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                print("\n".join(service.records()), file=sys.stderr)
                raise


if __name__ == "__main__":
    main()
