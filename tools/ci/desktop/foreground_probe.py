#!/usr/bin/env python3
"""Exercise foreground services and clients from an extracted desktop archive."""

from contextlib import contextmanager
import hashlib
import ipaddress
from itertools import pairwise
import json
import os
from pathlib import Path
import platform
import re
import shlex
import signal
import socket
import ssl
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import foreground_evidence
from foreground_log import bounded_lines
import fs_publish_evidence
import fs_tree_evidence
import package_layout
import resolver_evidence


WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
PROBE_CONFIG = Path(__file__).with_name("probe.conf")
PROCESS_FLAGS = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
STOP_SIGNAL = signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM
LIBEXEC = Path(package_layout.LIBEXEC)
STATISTIC = ("-s", "desktop-package", "-n", "restart", "-q")
VALUE = "42"
ARM_OPTIONS = foreground_evidence.ARM_OPTIONS
ARM_PEER_STARTUP = 60
NODE_HELLO_STARTUP = 40
RESOLVER_REQUEST = struct.Struct("!HHii4s")
RESOLVER_RESPONSE = struct.Struct("!HH4s")
RESOLVER_MAX_ANSWERS = 32
RESOLVER_MAX_NAME = 253


def private_directories(state, ipc):
    for directory in (state, ipc):
        directory.mkdir(mode=0o700)
    if WINDOWS:
        # Use the actual token SID: OWNER RIGHTS is not a qualified file owner.
        env = {**os.environ, "GNUNET_PROBE_STATE": str(state), "GNUNET_PROBE_IPC": str(ipc)}
        subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", """
                $ErrorActionPreference = 'Stop'
                $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
                foreach ($path in $env:GNUNET_PROBE_STATE, $env:GNUNET_PROBE_IPC) {
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($user)
                    $acl.SetAccessRuleProtection($true, $false)
                    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                        $user, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
                    $acl.AddAccessRule($rule)
                    Set-Acl -LiteralPath $path -AclObject $acl
                }
            """],
            env=env, stdin=subprocess.DEVNULL, check=True, timeout=15,
        )


def ready_line(process, output):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        with output.open("rb") as stream:
            line = stream.readline(4096)
        if line.endswith(b"\n"):
            return line.rstrip(b"\r\n")
        if process.poll() is not None:
            raise RuntimeError(f"{process.args[0]} exited before its first output: {process.returncode}")
        time.sleep(0.05)
    raise RuntimeError(f"{process.args[0]} did not report its first output")


def resolver_receive(stream, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("RESOLVER response deadline elapsed")
        stream.settimeout(remaining)
        block = stream.recv(size - len(data))
        if not block:
            raise RuntimeError("RESOLVER closed before the complete response")
        data.extend(block)
    return bytes(data)


def resolver_query(stream, wire_id, lookup):
    # Use the official frames directly: the public CLI can resolve localhost
    # without IPC and can supply a numeric fallback for an empty reverse reply.
    payload = lookup.payload
    length = RESOLVER_REQUEST.size + len(payload)
    request = RESOLVER_REQUEST.pack(length, 4, int(lookup.reverse), lookup.family, wire_id) + payload
    stream.settimeout(5)
    stream.sendall(request)
    deadline = time.monotonic() + 8
    maximum = RESOLVER_MAX_NAME + 1 if lookup.reverse else len(lookup.loopback.packed)
    answers = set()
    for _ in range(RESOLVER_MAX_ANSWERS + 1):
        header = resolver_receive(stream, RESOLVER_RESPONSE.size, deadline)
        length, message, echoed = RESOLVER_RESPONSE.unpack(header)
        size = length - RESOLVER_RESPONSE.size
        if message != 5 or echoed != wire_id or not 0 <= size <= maximum:
            raise RuntimeError(f"invalid RESOLVER response header: {header.hex()}")
        if size == 0:
            return answers
        if len(answers) == RESOLVER_MAX_ANSWERS:
            break
        data = resolver_receive(stream, size, deadline)
        if lookup.reverse:
            if not data.endswith(b"\0") or b"\0" in data[:-1] or size <= 1:
                raise RuntimeError("invalid RESOLVER PTR payload")
            answer = resolver_evidence.normalized_hostname(data[:-1].decode("ascii"))
            if not lookup.valid_answer(answer):
                raise RuntimeError(f"empty or numeric RESOLVER PTR payload: {answer!r}")
        else:
            if size != maximum:
                raise RuntimeError("wrong RESOLVER address family or payload width")
            answer = str(ipaddress.ip_address(data))
        if answer in answers:
            raise RuntimeError(f"duplicate RESOLVER answer: {answer}")
        answers.add(answer)
    raise RuntimeError("RESOLVER answer count exceeded the native result limit")


def native_resolver_results(lookup):
    try:
        if lookup.reverse:
            endpoint = (lookup.query, 0) if lookup.family == socket.AF_INET else (lookup.query, 0, 0, 0)
            name, _ = socket.getnameinfo(endpoint, socket.NI_NAMEREQD | socket.NI_NUMERICSERV)
            return {resolver_evidence.normalized_hostname(name)}
        rows = socket.getaddrinfo(lookup.query, None, lookup.family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        answers = {ipaddress.ip_address(address[0]) for _, _, _, _, address in rows}
    except socket.gaierror as error:
        if any(error.errno == getattr(socket, name) for name in ("EAI_NONAME", "EAI_NODATA", "EAI_ADDRFAMILY")
               if hasattr(socket, name)):
            return set()
        raise
    if any(not address.is_loopback for address in answers):
        raise RuntimeError("host localhost resolves outside loopback")
    return {str(address) for address in answers}


def packaged_environment(prefix):
    env = {name: value for name, value in os.environ.items()
           if not name.upper().startswith(("GNUNET_", "LISTEN_", "XDG_", "LD_", "DYLD_"))}
    bindir = str(prefix / package_layout.BIN)
    env["PATH"] = bindir if WINDOWS else os.pathsep.join((bindir, os.defpath))
    return env


def verify_resolver_client(prefix, config, lookup, names, trace):
    result = subprocess.run(
        [prefix / "bin" / f"gnunet-resolver{EXE}", "-c", config, "--reverse", lookup.query],
        env=packaged_environment(prefix), stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
    )
    rows = result.stdout.decode("ascii", errors="backslashreplace").splitlines()
    expected, status = lookup.cli_result(rows, names)
    if result.returncode:
        status = "mismatch"
    print(json.dumps({"probe": "gnunet-resolver", "query": lookup.query, "exit": result.returncode,
                      "stdout": rows, "stderr": result.stderr.decode("utf-8", errors="replace"),
                      "expected": expected, "status": status}),
          file=trace, flush=True)
    if status == "mismatch":
        raise RuntimeError("shipped gnunet-resolver did not return the embedded service's reverse result")


def connect_winsock_local(stream, endpoint, pid):
    # Windows CPython can own a Winsock AF_UNIX socket but cannot marshal
    # SOCKADDR_UN. Keep its regular timeout, recv, sendall and close handling.
    import ctypes
    import errno
    import select

    winsock = ctypes.WinDLL("ws2_32", use_last_error=True)
    connect = winsock.connect
    connect.argtypes = (ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int)
    name = str(endpoint).encode("utf-8")
    address_layout = struct.Struct("=H108s")  # Windows SDK afunix.h
    if not name or b"\0" in name or len(name) >= address_layout.size - 2:
        raise ValueError(f"invalid Winsock Unix socket path: {endpoint}")
    address = address_layout.pack(stream.family, name)
    if connect(stream.fileno(), address, len(address)) != 0:
        code = ctypes.get_last_error()
        if code != errno.WSAEWOULDBLOCK:
            raise ctypes.WinError(code)
        _, writable, failed = select.select([], [stream], [stream], stream.gettimeout())
        if not writable and not failed:
            raise TimeoutError(f"Winsock connect timed out: {endpoint}")
        error = stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise ctypes.WinError(error)

    # On the connected handle, SIO_AF_UNIX_GETPEERPID returns the server PID.
    # Some Windows builds fill the DWORD but report zero output bytes.
    ioctl = winsock.WSAIoctl
    ioctl.argtypes = (ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                      ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
                      ctypes.c_void_p, ctypes.c_void_p)
    peer, count = ctypes.c_uint32(), ctypes.c_uint32()
    if ioctl(stream.fileno(), 0x58000100, None, 0, ctypes.byref(peer), ctypes.sizeof(peer),
             ctypes.byref(count), None, None) != 0:
        raise ctypes.WinError(ctypes.get_last_error())
    if count.value not in (0, ctypes.sizeof(peer)) or peer.value != pid:
        raise RuntimeError(f"wrong RESOLVER listener process: expected {pid}, received {peer.value}")


@contextmanager
def resolver_connection(endpoint, pid):
    # Winsock's AF_UNIX value is 1 even when CPython does not expose the family.
    with socket.socket(1 if WINDOWS else socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(5)
        if WINDOWS:
            connect_winsock_local(stream, endpoint, pid)
        else:
            stream.connect(str(endpoint))
            if Path(os.fsdecode(stream.getpeername())) != endpoint:
                raise RuntimeError("RESOLVER connection did not target the node's private listener")
            if sys.platform == "linux":
                peer = struct.Struct("=iII")
                peer_pid, uid, _ = peer.unpack(stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, peer.size))
                if peer_pid != pid or uid != os.geteuid():
                    raise RuntimeError("wrong RESOLVER listener process or owner")
        yield stream


def verify_resolver(process, prefix, ipc, log):
    endpoint = ipc / "resolver"
    config = ipc.parent / "resolver.conf"
    config.write_bytes(b"[resolver]\nUNIXPATH = " + os.fsencode(endpoint) + b"\n")
    system = platform.system()
    with log.open("x", encoding="utf-8") as trace, resolver_connection(endpoint, process.pid) as stream:
        if process.poll() is not None:
            raise RuntimeError("node exited before the RESOLVER checks")
        for index, lookup in enumerate(resolver_evidence.LOOKUPS):
            expected = native_resolver_results(lookup)
            observed = resolver_query(stream, bytes((0, 0xff, 0x80, index)), lookup)
            status = lookup.response_status(observed, expected, system)
            print(json.dumps({"record": lookup.record, "query": lookup.query, "native": sorted(expected),
                              "resolver": sorted(observed), "status": status}), file=trace, flush=True)
            if status == "mismatch":
                raise RuntimeError(f"RESOLVER {lookup.record} for {lookup.query} did not match the host; see {log}")
            if lookup.reverse:
                verify_resolver_client(prefix, config, lookup, observed, trace)
        if process.poll() is not None:
            raise RuntimeError("node exited during the RESOLVER checks")


def observe_node_hello(process, prefix, ipc, config, env, ready, log):
    deadline = time.monotonic() + NODE_HELLO_STARTUP
    options = ("--export-hello", "--pils-socket", ipc / "pils")
    delay = 0.05
    limit = foreground_evidence.NODE_HELLO_LIMIT
    while (remaining := deadline - time.monotonic()) > 0:
        if process.poll() is not None:
            raise RuntimeError(f"node exited before publishing its HELLO: {process.returncode}")
        result = invoke_client(prefix, "gnunet-hello", config, env, options, remaining)
        if result.returncode != 0:
            raise RuntimeError(f"gnunet-hello exited with {result.returncode}: {result.stderr[:limit]!r}")
        raw = result.stdout
        if foreground_evidence.matches_node_hello(foreground_evidence.node_hello_line(raw), ready):
            if process.poll() is not None:
                raise RuntimeError(f"node exited while publishing its HELLO: {process.returncode}")
            with log.open("xb") as stream:
                stream.write(raw)
            return
        time.sleep(min(delay, max(0, deadline - time.monotonic())))
        delay = min(delay * 2, 1)
    raise TimeoutError("node HELLO did not advertise its exact bound communicator endpoints")


def run_node(prefix, state, ipc, config, logs, profile, phase, *, resolver_log=None):
    binary = prefix / "bin" / f"gnunet-node{EXE}"
    output, errors, hello = (logs / profile.artifact(phase, suffix) for suffix in ("stdout", "stderr", "hello"))
    env = packaged_environment(prefix)
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            process = subprocess.Popen(
                [binary, "--state-directory", state, "--ipc-directory", ipc,
                 "--config", config, "--system-dns", *profile.arguments()],
                env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, creationflags=PROCESS_FLAGS,
            )
            try:
                line = ready_line(process, output)
                ready = foreground_evidence.node_ready(line, profile)
                observe_node_hello(process, prefix, ipc, config, env, ready, hello)
                if resolver_log is not None:
                    verify_resolver(process, prefix, ipc, resolver_log)
                if process.poll() is not None:
                    raise RuntimeError("node exited before the stop request")
            finally:
                stop_foreground(process)
            if process.returncode != 0:
                raise RuntimeError(f"node did not retire cleanly: {process.returncode}")
        if (bounded_lines(output, foreground_evidence.NODE_OUTPUT_LIMIT) != [line, b"STOPPED"]
                or any(ipc.iterdir())):
            raise RuntimeError("node did not report retirement and remove its IPC endpoints")
        if not (state / "peer.key").is_file():
            raise RuntimeError("node did not persist its peer key")
        print(line.decode("ascii"), flush=True)
        return ready.peer
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        for log_file in (output, errors):
            if log_file.is_file():
                with log_file.open("rb") as stream:
                    print(stream.read(16 * 1024).decode("utf-8", errors="replace"), file=sys.stderr)
        raise


def invoke_client(prefix, name, config, env, options, timeout):
    configuration = [] if config is None else ["-c", config]
    return subprocess.run(
        [prefix / "bin" / f"{name}{EXE}", *configuration, *options],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
    )


def client(prefix, name, config, env, trace, *options, expected_exit=0,
           expected_diagnostic=None, timeout=30):
    print(f"$ {shlex.join((name, *options))}", file=trace, flush=True)
    result = invoke_client(prefix, name, config, env, options, timeout)
    print(f"exit={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}",
          file=trace, flush=True)
    if result.returncode != expected_exit:
        raise RuntimeError(f"{name} exited with {result.returncode}, expected {expected_exit}: "
                           f"{result.stderr!r} {result.stdout!r}")
    if expected_diagnostic is not None and expected_diagnostic.encode("ascii") not in result.stderr:
        raise RuntimeError(f"{name} did not report {expected_diagnostic!r}: {result.stderr!r}")
    return result.stdout.splitlines()


def verify_gns_defaults(prefix, trace):
    data = prefix / "share/gnunet"
    config = data / "node.conf"
    env = packaged_environment(prefix)
    # Check both defaults and managed executable discovery after relocation.
    for option, expected in (("DATADIR", data), ("LIBEXECDIR", prefix / LIBEXEC)):
        rows = client(prefix, "gnunet-config", config, env, trace, "-s", "PATHS", "-o", option)
        if len(rows) != 1 or not expected.samefile(os.fsdecode(rows[0])):
            raise RuntimeError(f"gnunet-config selected {option} outside the extracted archive: {rows!r}")
    # These exact public zone keys and handler ship in GNUnet 0.29.0.
    authority = b"000G0522TTKQESZ9KPRT2K0RA9ZC8YMD52D2XYVYVGPDCNPMWHH9QXXF4W"
    for section, option, expected in (
        ("gns", ".pin.gns.alt", authority),
        ("gns", ".gnunet.gns.alt", authority),
        ("uri", "gns", b"gnunet-namestore -e 1a -u"),
    ):
        rows = client(prefix, "gnunet-config", config, env, trace, "-s", section, "-o", option)
        if rows != [expected]:
            raise RuntimeError(f"unexpected packaged [{section}] {option}: {rows!r}")


def verify_transport_credentials(prefix, state):
    key, cert = state / "transport-key.pem", state / "transport-cert.pem"
    name = "gnunet-transport-certificate-creation"
    client(prefix, name, None, packaged_environment(prefix), sys.stdout, str(key), str(cert))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    certificate = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    row = {"command": name, "certificate_sha256": hashlib.sha256(certificate).hexdigest()}
    print("CREDENTIAL_OBSERVATION " + json.dumps(row), flush=True)


def wait_for_arm(process, ipc):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"ARM exited before binding its endpoints: {process.returncode}")
        # Do not connect to STATISTICS here: the packaged client must trigger it.
        if all(os.path.lexists(ipc / name) for name in ("arm", "statistics")):
            return
        time.sleep(0.05)
    raise RuntimeError("ARM did not bind its control and STATISTICS activation endpoints")


def stop_foreground(process):
    if process.poll() is not None:
        return
    try:
        process.send_signal(STOP_SIGNAL)
        process.wait(timeout=20)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def verify_gns_uri(prefix, env, trace):
    # The URI handler inherits the same default config as the dispatcher.
    def run(name, *arguments, **options):
        return client(prefix, name, None, env, trace, *arguments, **options)

    def readback():
        return [row.decode("ascii") for row in run("gnunet-namestore", "-z", "package-zone", "-D", "-r")]

    run("gnunet-identity", "-C", "package-zone")
    keys = run("gnunet-identity", "-C", "package-destination", "-V")
    if len(keys) != 1 or not re.fullmatch(rb"[0-9A-Z]{58}", keys[0]):
        raise RuntimeError(f"IDENTITY did not return one typed public key: {keys!r}")
    key = keys[0].decode("ascii")
    before = readback()
    if before:
        raise RuntimeError(f"new NAMESTORE zone was not empty: {before!r}")
    run("gnunet-uri", f"gnunet://gns/{key}/package-check")
    imported = readback()
    run("gnunet-uri", "gnunet://gns/invalid/package-check", expected_exit=1)
    return {"key": key, "before": before, "imported": imported, "invalid_exit": 1,
            "after_invalid": readback()}


@contextmanager
def managed_arm(prefix, ipc, config, env, log):
    binary = prefix / LIBEXEC / f"gnunet-service-arm{EXE}"
    try:
        with log.open("xb") as output:
            process = subprocess.Popen(
                [binary, "-c", config], env=env, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT, creationflags=PROCESS_FLAGS,
            )
            try:
                wait_for_arm(process, ipc)
                yield process
            except BaseException:
                try:
                    stop_foreground(process)
                except (OSError, subprocess.SubprocessError) as error:
                    print(f"ARM cleanup: {error}", file=sys.stderr)
                raise
    except (OSError, RuntimeError, subprocess.SubprocessError):
        if log.is_file():
            with log.open("rb") as output:
                output.seek(max(0, log.stat().st_size - 16 * 1024))
                print(output.read(16 * 1024).decode("utf-8", errors="replace"), file=sys.stderr)
        raise


def retire_arm(process, ipc, run):
    run("gnunet-arm", *ARM_OPTIONS, "-e")
    exit_code = process.wait(timeout=20)
    if exit_code != 0:
        raise RuntimeError(f"ARM did not retire cleanly: {exit_code}")
    endpoints = sorted(path.name for path in ipc.iterdir())
    if endpoints:
        raise RuntimeError(f"ARM left its original IPC endpoints behind: {endpoints}")
    return {"manager_exit": exit_code, "remaining_ipc": endpoints}


def arm_cycle(prefix, ipc, config, env, log, trace, database, previous):
    def run(name, *options):
        return client(prefix, name, config, env, trace, *options)

    def statistics(*options):
        return run("gnunet-statistics", *STATISTIC, *options)

    def observe_state(state):
        expected = foreground_evidence.STATISTICS_STATE[state].encode("ascii")
        rows = run("gnunet-arm", *foreground_evidence.ARM_LIST_OPTIONS)
        matches = [row for row in rows if row.startswith(b"statistics ")]
        if matches != [expected]:
            raise RuntimeError(f"expected STATISTICS to be {state}, observed {matches!r}")
        return matches[0].decode("ascii")

    before_database = optional_file_sha256(database)
    if before_database != previous:
        raise RuntimeError("STATISTICS database differs from the snapshot left by the previous ARM cycle")
    initial = previous is None
    with managed_arm(prefix, ipc, config, env, log) as process:
        observation = {"database_before": before_database, "before_trigger": observe_state("stopped")}
        first = statistics()
        observation["after_trigger"] = observe_state("started")
        if initial:
            if first or statistics("-p", VALUE):
                raise RuntimeError("unexpected output from empty STATISTICS GET or persistent SET")
            observation.update(before_set=[], persistent_set=VALUE)
        rows = statistics() if initial else first
        if rows != [f"{VALUE:>16}".encode("ascii")]:
            raise RuntimeError(f"STATISTICS GET did not return the persistent value: {rows!r}")
        if initial:
            observation["gns_uri"] = verify_gns_uri(prefix, env, trace)
        observation.update(retire_arm(process, ipc, run), phase="start" if initial else "restart",
                           statistics=rows[0].decode("ascii").strip())
        digest = optional_file_sha256(database)
        if digest is None:
            raise RuntimeError("STATISTICS did not persist its configured database before ARM retired")
        observation["database_after"] = digest
        print("ARM_OBSERVATION " + json.dumps(observation), file=trace, flush=True)
        return digest


def arm_environment(prefix, work, name, overrides):
    state, ipc = (work / f"{name}-{part}" for part in ("state", "ipc"))
    private_directories(state, ipc)
    config = state / "gnunet.conf"
    data = prefix / "share/gnunet"
    config.write_bytes((data / "node.conf").read_bytes() + b"""
[PATHS]
GNUNET_HOME = $GNUNET_PACKAGE_STATE
GNUNET_USER_RUNTIME_DIR = $GNUNET_PACKAGE_IPC
""" + overrides)
    env = packaged_environment(prefix)
    env.update(GNUNET_PACKAGE_STATE=str(state), GNUNET_PACKAGE_IPC=str(ipc), XDG_CONFIG_HOME=str(state))
    return ipc, config, env


def observe_arm_peer(prefix, ipc, config, env, log, trace, phase):
    def run(name, *options):
        return client(prefix, name, config, env, trace, *options)

    with managed_arm(prefix, ipc, config, env, log) as process:
        deadline = time.monotonic() + ARM_PEER_STARTUP
        observations = {}

        def query(step):
            command = foreground_evidence.ARM_PEER_COMMANDS[step]
            name, *options = command
            remaining = deadline - time.monotonic()
            if process.poll() is not None:
                raise RuntimeError(f"default ARM exited during startup: {process.returncode}")
            if remaining <= 0:
                raise TimeoutError(f"default ARM readiness deadline expired before {name}")
            result = invoke_client(prefix, name, config, env, options, remaining)
            limit = foreground_evidence.ARM_COMMAND_OUTPUT_LIMIT
            if result.returncode != 0:
                raise RuntimeError(f"{shlex.join(command)} exited with {result.returncode}: "
                                   f"{result.stderr[:limit]!r} {result.stdout[:limit]!r}")
            if len(result.stdout) > limit:
                raise RuntimeError(f"{name} exceeded the command output bound")
            output = foreground_evidence.arm_command_output(result.stdout.decode("utf-8").splitlines())
            observations[step] = {"kind": "managed-command", "phase": phase, "command": list(command),
                                  "exit": result.returncode, "output": output}
            return output

        rows = query("pils")
        peer = foreground_evidence.arm_peer_identity(rows)
        if peer is None:
            raise RuntimeError(f"PILS did not publish a verified identity: {rows!r}")
        query("transport")  # Successful exit requires the official links END.
        query("cadet")  # Successful exit requires the official peers END.
        delay = 0.25
        while True:
            rows = query("hello")
            hello = rows[0] if len(rows) == 1 else ""
            announced = foreground_evidence.arm_hello(hello, peer)
            workers = query("statistics")
            with log.open("rb") as stream:
                output = stream.read(foreground_evidence.ARM_PEER_LOG_LIMIT + 1)
            if len(output) > foreground_evidence.ARM_PEER_LOG_LIMIT:
                raise RuntimeError("default ARM exceeded the readiness log bound")
            if (announced and foreground_evidence.arm_workers_ready(workers)
                    and foreground_evidence.topology_readiness(output.splitlines()) == 1):
                break
            time.sleep(min(delay, max(0, deadline - time.monotonic())))
            delay = min(1, delay * 2)
        started = query("arm")
        if not foreground_evidence.arm_started(started):
            raise RuntimeError(f"default ARM services did not stay started: {started!r}")
        retired = {"kind": "managed-phase", "phase": phase, **retire_arm(process, ipc, run)}
        for row in (*observations.values(), retired):
            print(foreground_evidence.ARM_PEER_OBSERVATION + json.dumps(row), file=trace)
        trace.flush()
        return peer


def verify_managed_services(prefix, work, logs):
    # Keep STATISTICS dormant until its first client connects. The default peer
    # processes use it while starting, so they run in a separate ARM state.
    ipc, config, env = arm_environment(prefix, work, "arm", b"""
[arm]
START_USER_SERVICES = YES
START_SYSTEM_SERVICES = NO

[statistics]
RUN_PER_USER = YES

[identity]
RUN_PER_USER = YES

[namestore]
RUN_PER_USER = YES
URI_IMPORT_EGO = package-zone
""")
    with (logs / foreground_evidence.ARM).open("x", encoding="utf-8") as trace:
        paths = client(prefix, "gnunet-config", config, env, trace, "-s", "statistics", "-o", "DATABASE", "-f")
        if len(paths) != 1:
            raise RuntimeError(f"expected one packaged STATISTICS database path: {paths!r}")
        database = Path(os.fsdecode(paths[0])).resolve()
        if not database.is_relative_to(config.parent.resolve()):
            raise RuntimeError(f"packaged STATISTICS database is outside its private state: {database}")
        snapshot = None
        for phase in ("start", "restart"):
            print(f"ARM {phase}", file=trace, flush=True)
            snapshot = arm_cycle(prefix, ipc, config, env, logs / f"arm-{phase}.log", trace, database, snapshot)
        ipc, config, env = arm_environment(prefix, work, "arm-peer", b"""
[peerstore]
USE_INCLUDED_HELLOS = NO
""")
        peers = []
        for phase in foreground_evidence.ARM_PEER_PHASES:
            print(f"Default ARM {phase}", file=trace, flush=True)
            log = logs / foreground_evidence.ARM_PEER_LOGS[phase]
            peers.append(observe_arm_peer(prefix, ipc, config, env, log, trace, phase))
        if peers[0] != peers[1]:
            raise RuntimeError("default ARM restart changed its persisted peer identity")
    print("Verified default ARM peer startup and restart, STATISTICS persistence and local GNS URI import",
          flush=True)


@contextmanager
def staged_process(binary, options, env, work, label, trace):
    output, errors = (work / f"{label}.{suffix}" for suffix in ("stdout", "stderr"))
    print(f"{label}: start {binary.name}", file=trace, flush=True)
    try:
        with output.open("xb") as stdout, errors.open("xb") as stderr:
            process = subprocess.Popen([binary, *options], env=env, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, creationflags=PROCESS_FLAGS)
            try:
                yield process, output
                if process.poll() is not None:
                    raise RuntimeError(f"{label} exited before its stop request: {process.returncode}")
            finally:
                stop_foreground(process)
                print(f"{label}: exit={process.returncode}", file=trace, flush=True)
            if process.returncode != 0:
                raise RuntimeError(f"{label} did not stop cleanly: {process.returncode}")
    except BaseException:
        for path in (output, errors):
            if path.is_file():
                with path.open("rb") as stream:
                    stream.seek(max(0, path.stat().st_size - 16 * 1024))
                    print(f"{path.name}: {stream.read()!r}", file=trace, flush=True)
        raise


def publication_observation(trace, **fields):
    print(foreground_evidence.PUBLICATION_OBSERVATION + json.dumps(fields), file=trace, flush=True)


def local_download(prefix, env, config, trace, uri, output, expected):
    client(prefix, "gnunet-download", config, env, trace, "--no-network",
           "-o", str(output), uri.decode("ascii"))
    with output.open("rb") as stream:
        downloaded = stream.read(len(expected) + 1)
    if downloaded != expected:
        raise RuntimeError(f"local CHK download differs from expected bytes for {output.name}")
    return hashlib.sha256(downloaded).hexdigest()


def publication_cycle(prefix, env, config, work, source, output, phase, trace, previous=None):
    binary = prefix / "bin" / f"gnunet-auto-share{EXE}"
    expected = source.read_bytes()
    with staged_process(binary, ["-c", config, "-D", "-d", source.parent],
                        env, work, phase, trace) as (process, rows):
        uri = ready_line(process, rows)
        if not uri.startswith(b"gnunet://fs/chk/") or uri == previous:
            raise RuntimeError(f"{phase}: expected a new CHK publication, got {uri!r}")
        downloaded = local_download(prefix, env, config, trace, uri, output, expected)
    with rows.open("rb") as stream:
        if stream.read(len(uri) + 3) not in (uri + b"\n", uri + b"\r\n"):
            raise RuntimeError(f"{phase}: expected exactly one published URI")
    publication_observation(trace, phase=phase, file=source.name, uri=uri.decode("ascii"),
                            source_sha256=hashlib.sha256(expected).hexdigest(), download_sha256=downloaded)
    return uri


def optional_file_sha256(path):
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except FileNotFoundError:
        return None


def verify_missing_catalog(prefix, env, config, watched, catalog, trace):
    image = catalog / "catalog.image"
    wal = catalog / "records.wal"
    before = optional_file_sha256(wal)
    image.unlink()
    diagnostic = foreground_evidence.MISSING_CATALOG_DIAGNOSTIC
    rows = client(prefix, "gnunet-auto-share", config, env, trace, "-D", "-d", str(watched),
                  expected_exit=1, expected_diagnostic=diagnostic, timeout=15)
    after = optional_file_sha256(wal)
    if rows or os.path.lexists(image) or after != before:
        raise RuntimeError("automatic sharing did not leave the missing catalog and its WAL unchanged")
    publication_observation(trace, phase="missing-catalog", exit=1, stdout=[], image="missing",
                            diagnostic=diagnostic, wal_before_sha256=before, wal_after_sha256=after)


def published_chk(lines, source):
    marker = b"Publishing `" + os.fsencode(source) + b"' done."
    rows = [uri for name, uri in pairwise(lines) if name == marker]
    before, after = b"URI is `", b"'."
    if len(rows) == 1 and rows[0].startswith(before) and rows[0].endswith(after):
        uri = rows[0][len(before):-len(after)].decode("ascii")
        if fs_tree_evidence.CHK.fullmatch(uri):
            return uri
    raise RuntimeError(f"gnunet-publish did not report one CHK for {source.name}")


def downloaded_tree(directory):
    entries = {}
    for entry in directory.rglob("*"):
        name = entry.relative_to(directory).as_posix()
        if len(entries) >= 8 or entry.is_symlink():
            raise RuntimeError(f"unexpected recursive FS entry: {name}")
        if entry.is_dir():
            entries[name] = None
        elif entry.is_file() and entry.stat().st_size <= 64 * 1024:
            with entry.open("rb") as stream:
                entries[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        else:
            raise RuntimeError(f"unexpected recursive FS output: {name}")
    return entries


def verify_fs_tree(prefix, env, config, work, log):
    source = work / "tree-source"
    for relative, data in fs_tree_evidence.CONTENTS.items():
        file = source / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
    publication_state = work / "tree-publication"
    publication_state.mkdir(mode=0o700)
    publish_env = dict(env, **{name: str(publication_state) for name in ("TMPDIR", "TMP", "TEMP")})
    with log.open("x", encoding="utf-8") as trace:
        rows = client(prefix, "gnunet-publish", config, publish_env, trace, "-n", "-D", "-a", "1", str(source))
        root_uri = published_chk(rows, source)
        nested_uri = published_chk(rows, source / fs_tree_evidence.CHILD)
        outputs = {}
        for case, index in fs_tree_evidence.ROOT_INDEX.items():
            directory = work / f"tree-{case}"
            directory.mkdir()
            targets = [(index, root_uri)]
            if case == "plain":
                targets.append((fs_tree_evidence.CHILD, nested_uri))
            for output, uri in targets:
                client(prefix, "gnunet-download", config, env, trace,
                       "-n", "-R", "-o", str(directory / output), uri)
            outputs[case] = downloaded_tree(directory)
        row = {"root_uri": root_uri, "nested_uri": nested_uri, "outputs": outputs}
        print(fs_tree_evidence.OBSERVATION + json.dumps(row), file=trace, flush=True)
        fs_tree_evidence.validate(row)


def verify_fs_clients(prefix, work, logs):
    state, ipc = work / "fs-state", work / "fs-ipc"
    private_directories(state, ipc)
    watched, downloads = state / "shared", state / "downloads"
    catalog = state / "publication-catalog"
    watched.mkdir(mode=0o700)
    downloads.mkdir(mode=0o700)
    env = packaged_environment(prefix)
    env.update(GNUNET_PACKAGE_STATE=str(state), GNUNET_PACKAGE_IPC=str(ipc),
               GNUNET_PACKAGE_PUBLICATION=str(catalog))
    config = Path(__file__).with_name("auto-share.conf")
    services = prefix / LIBEXEC
    with (logs / foreground_evidence.PUBLICATION).open("x", encoding="utf-8") as trace:
        client(prefix, "gnunet-auto-share", config, env, trace,
               "--initialize-state", str(watched))
        if not (catalog / "catalog.image").is_file():
            raise RuntimeError("automatic sharing did not initialize the selected catalog")
        publication_observation(trace, catalog="initialized")

        @contextmanager
        def service(name, phase):
            binary = services / f"gnunet-service-{name}{EXE}"
            with staged_process(binary, ["-c", config], env, work, f"{name}-{phase}", trace) as actor:
                line = ready_line(*actor)
                print(f"{name}: {line!r}", file=trace, flush=True)
                if not line.startswith(f"READY {name} ".encode("ascii")):
                    raise RuntimeError(f"{name} did not report readiness")
                yield

        original = watched / "first.txt"
        original_bytes = b"first packaged publication\n"
        original.write_bytes(original_bytes)
        with service("datastore", "start"), service("fs", "start"):
            first = publication_cycle(prefix, env, config, work, original, downloads / "first",
                                      "auto-share-start", trace)
        if any(ipc.iterdir()):
            raise RuntimeError("publication services left IPC endpoints before restart")
        publication_observation(trace, phase="storage-retired", remaining_ipc=[])

        fresh = watched / "second.txt"
        fresh.write_bytes(b"a different publication after restart\n")
        with service("datastore", "restart"), service("fs", "restart"):
            recovered = local_download(prefix, env, config, trace, first, downloads / "recovered",
                                       original_bytes)
            publication_observation(trace, phase="original-after-restart", uri=first.decode("ascii"),
                                    download_sha256=recovered)
            publication_cycle(prefix, env, config, work, fresh, downloads / "second",
                              "auto-share-restart", trace, previous=first)
            verify_missing_catalog(prefix, env, config, watched, catalog, trace)
            verify_fs_tree(prefix, env, config, work, logs / fs_tree_evidence.LOG)
        if any(ipc.iterdir()):
            raise RuntimeError("publication services left IPC endpoints after retirement")
        if {entry.name for entry in watched.iterdir()} != {original.name, fresh.name}:
            raise RuntimeError("automatic sharing changed the watched fixture entries")
        publication_observation(trace, catalog="external", remaining_ipc=[], source_state=[])
    print("Verified packaged FS publication, storage restart and recursive downloads",
          flush=True)


def observe_fs_publish_helper(binary, work, log, env):
    root = work / fs_publish_evidence.ROOT
    for parts in fs_publish_evidence.FILES:
        filename = root.joinpath(*parts)
        filename.parent.mkdir(parents=True, exist_ok=True)
        filename.write_bytes(b"packaged FS publish helper fixture\n")
    with log.open("xb") as output:
        subprocess.run([binary, root.name, "-"], cwd=work, env=env, stdin=subprocess.DEVNULL,
                       stdout=output, check=True, timeout=15)


def verify_node_profiles(prefix, work, logs):
    base = PROBE_CONFIG.read_text(encoding="ascii")
    resolver_log = logs / resolver_evidence.LOG
    peers = set()
    for profile in foreground_evidence.NODE_PROFILES:
        state, ipc = (work / f"{profile.name}-{part}" for part in ("state", "ipc"))
        config = work / f"{profile.name}.conf"
        config.write_text(profile.configuration(base), encoding="ascii")
        private_directories(state, ipc)
        original = None
        for phase in foreground_evidence.NODE_PHASES:
            peer = run_node(prefix, state, ipc, config, logs, profile, phase, resolver_log=resolver_log)
            resolver_log = None
            if original is not None and peer != original:
                raise RuntimeError(f"restarted {profile.name} node changed identity")
            original = peer
        if original in peers:
            raise RuntimeError(f"independent {profile.name} node reused another peer identity")
        if not peers:
            verify_transport_credentials(prefix, state)
        peers.add(original)


def exercise(prefix, logs):
    prefix = prefix.resolve(strict=True)
    system = platform.system()
    if system in package_layout.ELF_RUNTIME_SYSTEMS:
        import elf_runtime

        elf_runtime.observe(prefix, system)
    elif WINDOWS:
        import windows_runtime

        windows_runtime.observe(prefix, packaged_environment(prefix))
    binary = prefix / "bin" / f"gnunet-node{EXE}"
    fs_publish_helper = prefix / LIBEXEC / f"gnunet-helper-fs-publish{EXE}"
    for path in (binary, prefix / "bin" / f"gnunet-arm{EXE}",
                 prefix / "bin" / f"gnunet-hello{EXE}",
                 prefix / "bin" / f"gnunet-identity{EXE}",
                 prefix / "bin" / f"gnunet-uri{EXE}",
                 prefix / "bin" / f"gnunet-namestore{EXE}",
                 prefix / "bin" / f"gnunet-resolver{EXE}",
                 prefix / "bin" / f"gnunet-statistics{EXE}",
                 prefix / LIBEXEC / f"gnunet-service-arm{EXE}",
                 prefix / LIBEXEC / f"gnunet-service-identity{EXE}",
                 prefix / LIBEXEC / f"gnunet-service-namestore{EXE}",
                 prefix / LIBEXEC / f"gnunet-service-resolver{EXE}",
                 prefix / LIBEXEC / f"gnunet-service-statistics{EXE}",
                 fs_publish_helper,
                 prefix / "share/gnunet/config.d/00-paths.conf",
                 prefix / "share/gnunet/service/README.md", prefix / "share/doc/gnunet/LICENSE"):
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"missing staged file: {path}")
    with (logs / "gns-defaults.log").open("x", encoding="utf-8") as trace:
        verify_gns_defaults(prefix, trace)
    # Unix socket paths must be short. macOS /tmp aliases the physical path.
    temp_root = None if WINDOWS else ("/private/tmp" if sys.platform == "darwin" else "/tmp")
    with TemporaryDirectory(prefix="gn-node-", dir=temp_root) as scratch:
        directory = Path(scratch).resolve(strict=True)
        observe_fs_publish_helper(fs_publish_helper, directory, logs / fs_publish_evidence.LOG,
                                  packaged_environment(prefix))
        verify_node_profiles(prefix, directory, logs)
        verify_managed_services(prefix, directory, logs)
        verify_fs_clients(prefix, directory, logs)
