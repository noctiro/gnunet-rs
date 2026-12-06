#!/usr/bin/env python3
"""Compare one official C/Rust STATISTICS client/service pair on private Unix and TCP listeners."""
import argparse
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, replace
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile

from build_reference import BUILD_ORIGINS
from daemon_compare.cases import comparison_case, execute
from daemon_compare.profiles import DIRECTIONS
from daemon_compare.inputs import ClientService, ReferenceBuild, snapshot_program, verify_digests
from daemon_compare.processes import Harness, private_environment

IPV6_UNAVAILABLE = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL, errno.ENOPROTOOPT}


def duplicate_listener(parent, minimum, foreign, errors, label):
    # A raw F_DUPFD result has no destructor. Defer already-handled signals
    # across acquisition/registration, then restore handlers before any launch.
    previous, pending = {}, {}
    fd = None
    registered = False
    original = None

    def defer(signum, frame):
        pending.setdefault(signum, frame)

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handler = signal.getsignal(signum)
            if callable(handler):
                previous[signum] = handler
                signal.signal(signum, defer)
        fd = fcntl.fcntl(parent.fileno(), fcntl.F_DUPFD, minimum)
        foreign.append(fd)
        registered = True
    except BaseException as error:
        original = error
        if fd is not None and not registered:
            try:
                os.close(fd)
            except BaseException as cleanup:
                errors.append({'name':label, 'phase':'unregistered-fd-close',
                               'fd':fd, 'error':type(cleanup).__name__+': '+str(cleanup)})
    finally:
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except BaseException as error:
                errors.append({'name':label, 'phase':'restore-signal-'+str(signum),
                               'error':type(error).__name__+': '+str(error)})
                if original is None:
                    original = error
    if original is not None:
        raise original
    for signum, frame in pending.items():
        previous[signum](signum, frame)


def write_config(path, *, unix=None, port=0, host="127.0.0.1", bind="127.0.0.1", database=None, deny=False):
    # An empty GNUnet filename can expand to the cwd. Only TCP can answer when
    # the configured Unix name is unused in this case's private directory.
    unix = unix if unix is not None else path.with_suffix(".no-socket")
    text = (f"[statistics]\nUNIXPATH = {unix}\nPORT = {port}\nHOSTNAME = {host}\nBINDTO = {bind}\n"
            "DISABLEV6 = YES\nUNIX_MATCH_UID = YES\nUNIX_MATCH_GID = NO\nSTART_ON_DEMAND = NO\n")
    if database is not None:
        text += f"DATABASE = {database}\n"
    if deny:
        text += "ACCEPT_FROM = 192.0.2.1;\n"
    path.write_text(text, encoding="utf-8")
    return path


def loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        return reserve.getsockname()[1]


@dataclass
class ListenerCase:
    harness: Harness
    pair: ClientService
    service_env: dict
    directory: Path
    row: dict

    @contextmanager
    def running(self, endpoint, *, config=None, environment=None, inherited=(), memory=False):
        argv = [str(self.pair.service), "-L", "ERROR"]
        if config is not None:
            argv.extend(("-c", str(config)))
        service = self.harness.start("service", argv, pass_fds=inherited,
                                     env=self.service_env if environment is None else environment)
        line = None
        if self.pair.c_client:
            mode = b"memory-only" if memory else b"official-set-snapshot"
            line = b"READY statistics persistence=" + mode + b"\n"
        # A passed Unix listener's peer credentials identify its creator, not the inheriting daemon.
        self.harness.ready(service, endpoint, line, verify_owner=not inherited and sys.platform == "linux")
        yield
        self.harness.finish(service, require_stop=True)

    def counter(self, name, config, value=None, *, persistent=False):
        argv = [str(self.pair.client), "-c", str(config), "-L", "ERROR", "-q", "-s", "runtime-oracle", "-n", "value"]
        if persistent:
            argv.append("-p")
        if value is not None:
            argv.append(str(value))
        return self.harness.command(name, argv)

    def expect(self, name, config, value):
        raw = self.counter(name, config)
        expected = b"" if value is None else str(value).encode("ascii")
        # An empty result is zero bytes. Nonempty quiet output is one padded decimal line.
        passed = raw == b"" if value is None else len(raw.splitlines()) == 1 and raw.strip() == expected
        self.harness.check(name + "-value", passed, {"stdout": raw.decode(errors="replace"), "expected": value})


def cross_listeners(case, endpoint, ipv4, ipv6=None):
    mode = endpoint.stat().st_mode & 0o777
    case.harness.check("private-unix-mode", mode == 0o700, oct(mode))
    unix = write_config(case.directory / "unix.conf", unix=endpoint)
    tcp = write_config(case.directory / "ipv4.conf", port=ipv4)
    case.counter("set-unix", unix, 31)
    case.expect("get-ipv4", tcp, 31)
    case.counter("set-ipv4", tcp, 47)
    case.expect("get-unix", unix, 47)
    if ipv6 is not None:
        conf = write_config(case.directory / "ipv6.conf", host="::1", port=ipv6)
        case.expect("get-ipv6", conf, 47)


def bound(case):
    directory = case.directory
    endpoint, port = directory / "s", loopback_port()
    config = write_config(directory / "service.conf", unix=endpoint, port=port, database=directory / "stats")
    with case.running(endpoint, config=config):
        cross_listeners(case, endpoint, port)
    case.harness.check("service-owned-path-removed", not endpoint.exists())


def inherited(case):
    endpoint = case.directory / "s"
    with ExitStack() as parents:
        def listen(family, address):
            sock = parents.enter_context(socket.socket(family, socket.SOCK_STREAM))
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(address)
            sock.listen(5)
            sock.setblocking(False)
            return sock

        sockets = [listen(socket.AF_UNIX, str(endpoint)), listen(socket.AF_INET, ("127.0.0.1", 0))]
        endpoint.chmod(0o700)
        try:
            ipv6 = listen(socket.AF_INET6, ("::1", 0))
        except OSError as error:
            if error.errno not in IPV6_UNAVAILABLE:
                raise
            case.row["skipped_profiles"] = [{"name": "ipv6", "errno": error.errno, "reason": str(error)}]
            ipv6_port = None
        else:
            sockets.append(ipv6)
            ipv6_port = ipv6.getsockname()[1]
        fds = []
        try:
            for sock in sockets:
                duplicate_listener(sock, 128 if not fds else fds[-1] + 32, fds, case.harness.cleanup_errors, "inherited")
            unused = case.directory / "unused"
            port = sockets[1].getsockname()[1]
            config = write_config(case.directory / "service.conf", unix=unused, bind="not-a-numeric-address.invalid",
                                  port=port, database=case.directory / "stats")
            env = dict(case.service_env, LISTEN_FDS=str(len(fds)), LISTEN_FDNAMES=":".join(map(str, fds)), LISTEN_PID="1")
            case.row["inherited_fds"] = fds.copy()
            with case.running(endpoint, config=config, environment=env, inherited=fds):
                cross_listeners(case, endpoint, port, ipv6_port)
                case.harness.check("ignores-configured-bind", not unused.exists())
            case.harness.check("parent-owned-path-remains", endpoint.exists())
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except BaseException as error:
                    case.harness.cleanup_errors.append({"phase": "inherited-fd-close", "fd": fd, "error": str(error)})


def acl(case):
    directory = case.directory
    endpoint, port = directory / "s", loopback_port()
    config = write_config(directory / "service.conf", unix=endpoint, port=port, database=directory / "stats", deny=True)
    unix = write_config(directory / "unix.conf", unix=endpoint)
    with case.running(endpoint, config=config):
        case.counter("set-unix", unix, 61)
        with socket.create_connection(("127.0.0.1", port), timeout=3) as denied:
            case.harness.check("tcp-denied", denied.recv(1) == b"")
        case.expect("unix-unaffected", unix, 61)


def default_config(case):
    directory = case.directory
    endpoint, xdg = directory / "s", directory / "xdg"
    xdg.mkdir()
    config = write_config(xdg / "gnunet.conf", unix=endpoint, database=directory / "stats")
    with case.running(endpoint, environment=dict(case.service_env, XDG_CONFIG_HOME=str(xdg))):
        case.counter("set", config, 65)
        case.expect("get", config, 65)


def shortened_path(configured):
    alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    prefix = os.fsencode(configured)
    digest = int.from_bytes(hashlib.sha512(prefix).digest()[:10], "big")
    suffix = bytes(alphabet[(digest >> shift) & 31] for shift in range(75, -1, -5))
    limit = 104 if sys.platform.startswith(("darwin", "freebsd", "openbsd", "netbsd")) else 108
    if len(prefix) < limit:
        return configured
    while len(prefix) + len(suffix) >= limit:
        prefix = prefix.rsplit(b"/", 1)[0]
    return Path(os.fsdecode(prefix + suffix))


def long_unix(case):
    parent = case.directory / ("a" * 70) / ("b" * 70)
    parent.mkdir(parents=True)
    configured = parent / "s"
    endpoint = shortened_path(configured)
    if not endpoint.is_relative_to(case.directory.parent):
        raise ValueError("shortened Unix socket would leave the private runtime")
    config = write_config(case.directory / "service.conf", unix=configured, database=case.directory / "stats")
    with case.running(endpoint, config=config):
        case.counter("set", config, 67)
        case.expect("get", config, 67)
        case.harness.check("exact-private-shortened-path", not configured.exists() and endpoint.stat().st_mode & 0o777 == 0o700)
    case.harness.check("shortened-path-removed", not endpoint.exists())


def memory_restart(case):
    endpoint = case.directory / "s"
    config = write_config(case.directory / "service.conf", unix=endpoint)
    defaults = case.directory / "empty-defaults"
    defaults.mkdir()
    env = dict(case.service_env, GNUNET_BASE_CONFIG=str(defaults))
    with case.running(endpoint, config=config, environment=env, memory=True):
        case.counter("set-persistent", config, 73, persistent=True)
        case.expect("live", config, 73)
    with case.running(endpoint, config=config, environment=env, memory=True):
        case.expect("after-restart", config, None)


CASES = {"bound": bound, "inherited": inherited, "acl": acl, "default-config": default_config,
         "long-unix": long_unix, "memory-restart": memory_restart}


def listener_environments(pair, runtime):
    client, service = pair.environments(private_environment(runtime))
    # Only the C build has an installed prefix. The standalone Rust build
    # loads the explicit private base and needs no system installation.
    official = client if pair.c_client else service
    del official["GNUNET_BASE_CONFIG"]
    return client, service


def run(args, report):
    report["direction"] = args.direction
    reference = ReferenceBuild.load(args.reference, "statistics", expected_origin=args.expect_origin)
    pair = ClientService.from_direction(reference, args.direction,
                                        rust_client=args.rust_statistics, rust_service=args.rust_service)
    roles = ("c_client", "rust_service") if pair.c_client else ("rust_statistics", "c_service")
    actors = dict(zip(roles, (pair.client, pair.service), strict=True))
    inputs = reference.bind(args.output, report, actors)
    binaries = args.output / "bin"
    binaries.mkdir(mode=0o700)
    def copy(path, role):
        return snapshot_program(path, binaries, role, expected=inputs.digests[path])

    active = replace(pair, client=copy(pair.client, "gnunet-statistics"),
                     service=copy(pair.service, "gnunet-service-statistics"))
    with tempfile.TemporaryDirectory(prefix="gst-") as temporary:
        runtime = Path(temporary)
        client_env, service_env = listener_environments(pair, runtime)
        for name, probe in CASES.items():
            with comparison_case(report["cases"], name) as row:
                output, directory = args.output / name, runtime / name
                output.mkdir()
                directory.mkdir()
                with Harness(output, client_env, report=row) as harness:
                    probe(ListenerCase(harness, active, service_env, directory, row))
    inputs.verify()
    verify_digests({active.client: inputs.digests[pair.client], active.service: inputs.digests[pair.service]})


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--expect-origin", choices=BUILD_ORIGINS, required=True)
    parser.add_argument("--direction", choices=DIRECTIONS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    actor = parser.add_mutually_exclusive_group(required=True)
    actor.add_argument("--rust-statistics", type=Path)
    actor.add_argument("--rust-service", type=Path)
    args = parser.parse_args(argv)
    if (args.direction == "C-to-Rust") != (args.rust_service is not None):
        parser.error("C-to-Rust requires --rust-service; Rust-to-C requires --rust-statistics")
    if args.rust_service is not None:
        args.rust_service = args.rust_service.resolve()
    if args.rust_statistics is not None:
        args.rust_statistics = args.rust_statistics.resolve()
    return args


def main():
    args = parse_args()
    report = execute(args, "statistics-listener-comparison", run, "cases", CASES)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
