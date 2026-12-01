#!/usr/bin/env python3
"""Build, verify and qualify desktop archives on native hosts."""

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time


WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
READY = re.compile(rb"READY ([0-9a-f]{64}) tcp=127\.0\.0\.1:(\d+) udp=127\.0\.0\.1:(\d+)")
PROBE_CONFIG = Path(__file__).with_name("desktop-probe.conf")
PROCESS_FLAGS = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
STOP_SIGNAL = signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM
STATISTIC = ("-s", "desktop-package", "-n", "restart", "-q")
VALUE = "42"
EVIDENCE_SCHEMA = 2
PACKAGE_PROBE = "desktop-archive-package-probe"
SERVICE_PROBE = "desktop-archive-service-probe"
DEPLOYMENT_PROBE = "desktop-archive-deployment-probe"
RESOLVER_LOG = "resolver.jsonl"
PROFILES = Path(__file__).with_name("desktop-profiles.json")
ROOT = Path(__file__).resolve().parents[2]
REVISION = re.compile(r"[0-9a-f]{40}")
RESOLVER_REQUEST = struct.Struct("!HHii4s")
RESOLVER_RESPONSE = struct.Struct("!HH4s")
RESOLVER_MAX_ANSWERS = 32
RESOLVER_MAX_NAME = 253


def checkout_revision(root=ROOT):
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", root, *args])

    fields = git("rev-parse", "--show-prefix", "--verify", "HEAD^{commit}").splitlines()
    if len(fields) != 2 or fields[0]:
        raise ValueError(f"expected a Git checkout at {root}")
    revision = fields[1].decode("ascii")
    if not REVISION.fullmatch(revision):
        raise ValueError(f"invalid Git commit in {root}")
    if git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
        raise ValueError(f"qualification requires a clean source checkout: {root}")
    return revision


def evidence_directory(archive):
    return archive.with_name(archive.name + ".evidence")


def archive_identity(archive):
    with archive.open("rb") as stream:
        return {"name": archive.name, "bytes": os.fstat(stream.fileno()).st_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def desktop_profiles():
    rows = json.loads(PROFILES.read_text(encoding="utf-8"))
    if not rows:
        raise ValueError("desktop profile matrix is empty")
    profiles = []
    names = set()
    for row in rows:
        name = row["target"]
        freebsd = row["system"] == "FreeBSD"
        if freebsd:
            release = row["release"]
            if not re.fullmatch(r"[0-9]+\.[0-9]+", release):
                raise ValueError(f"invalid FreeBSD release: {release!r}")
            name += f"-{release}"
        if name in names or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
            raise ValueError(f"invalid or duplicate desktop profile: {name!r}")
        names.add(name)
        extension = "zip" if row["system"] == "Windows" else "tar.gz"
        archive = f"gnunet-node-{name}.{extension}"
        base = "target/ci/freebsd/desktop" if freebsd else "target/ci/desktop"
        profiles.append({**row, "name": name, "archive": archive, "path": f"{base}/{archive}"})
    return profiles


def same_entries(directory, expected):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"expected a candidate directory: {directory}")
    actual = {path.name for path in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"{directory}: missing {sorted(expected - actual)!r}; "
                         f"unexpected {sorted(actual - expected)!r}")


def require_file(path):
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size == 0:
        raise ValueError(f"expected a nonempty regular file: {path}")


def read_passed(path, kind, revision, target=None):
    require_file(path)
    raw = path.read_bytes()
    report = json.loads(raw)
    if (not isinstance(report, dict) or type(report.get("schema")) is not int
            or report["schema"] != EVIDENCE_SCHEMA or report.get("kind") != kind
            or not isinstance(report.get("target"), str) or not report["target"]
            or (target is not None and report["target"] != target) or report.get("status") != "passed"
            or "error" in report):
        raise ValueError(f"{path}: no passing {kind} receipt")
    if report.get("source_revision") != revision:
        raise ValueError(f"{path}: receipt source revision does not match {revision}")
    return report, hashlib.sha256(raw).hexdigest()


def expect_archive(observed, expected, path):
    if (not isinstance(observed, dict) or type(observed.get("bytes")) is not int
            or observed != expected):
        raise ValueError(f"{path}: receipt does not identify the supplied archive")


def host_identity():
    return {"system": platform.system(), "machine": platform.machine(), "release": platform.release()}


def require_host(profile, host):
    if not isinstance(host, dict):
        raise ValueError(f"missing native host for {profile['name']}")
    machine = str(host.get("machine", "")).lower()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    release = host.get("release")
    if (host.get("system") != profile["system"] or machine != profile["machine"]
            or not isinstance(release, str) or not release
            or ("release" in profile and not re.fullmatch(
                rf"{re.escape(profile['release'])}-RELEASE(?:-p[0-9]+)?", release))):
        raise ValueError(f"wrong native host for {profile['name']}: {host!r}")


def check_profile(archive, directory, revision, profile):
    require_file(archive)
    actual = archive_identity(archive)
    target = profile["target"]
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"expected an evidence directory: {directory}")
    package_path = directory / "package.json"
    package, package_sha256 = read_passed(package_path, PACKAGE_PROBE, revision, target)
    expect_archive(package.get("archive"), actual, package_path)
    resolver = directory / RESOLVER_LOG
    require_file(resolver)
    if package.get("resolver_sha256") != archive_identity(resolver)["sha256"]:
        raise ValueError(f"{package_path}: RESOLVER evidence does not match the package receipt")
    host = package.get("host")
    require_host(profile, host)
    service_path = directory / "service.json"
    service, service_sha256 = read_passed(service_path, SERVICE_PROBE, revision, target)
    if service.get("package_receipt_sha256") != package_sha256:
        raise ValueError(f"{service_path}: service probe did not use the supplied package receipt")
    if type(service.get("exit_code")) is not int or service["exit_code"] != 0:
        raise ValueError(f"{service_path}: service probe did not exit successfully")
    for field in ("archive_before", "archive_after"):
        expect_archive(service.get(field), actual, service_path)
    return {"profile": profile["name"], "host": host, "archive": actual,
            "receipts": {"package.json": package_sha256, "service.json": service_sha256}}


def verify_candidate(archives, evidence, revision):
    if not REVISION.fullmatch(revision):
        raise ValueError("expected a full lowercase Git commit ID")
    profiles = desktop_profiles()
    same_entries(archives, {p["archive"] for p in profiles})
    same_entries(evidence, {f"desktop-evidence-{p['name']}" for p in profiles})
    result = [check_profile(archives / profile["archive"],
                            evidence / f"desktop-evidence-{profile['name']}", revision, profile)
              for profile in profiles]
    return {"schema": EVIDENCE_SCHEMA, "kind": "desktop-candidate", "status": "passed",
            "source_revision": revision, "profiles": result}


def candidate_manifest(archives, evidence, revision):
    return (json.dumps(verify_candidate(archives, evidence, revision), indent=2) + "\n").encode("utf-8")


def check_candidate(root):
    revision = checkout_revision()
    manifest = root / "desktop-candidate.json"
    require_file(manifest)
    actual = candidate_manifest(root / "archives", root / "evidence", revision)
    with manifest.open("rb") as stream:
        if stream.read(len(actual) + 1) != actual:
            raise ValueError(f"{manifest}: frozen manifest does not match the supplied archives and receipts")
    if checkout_revision() != revision:
        raise ValueError("source revision changed during candidate intake")
    return revision


def verify_deployment_inputs(candidate, archive, profile, revision):
    manifest = candidate / "desktop-candidate.json"
    require_file(manifest)
    with manifest.open("rb") as stream:
        raw = stream.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError(f"oversized candidate manifest: {manifest}")
    report = json.loads(raw)
    if (not isinstance(report, dict) or type(report.get("schema")) is not int
            or report["schema"] != EVIDENCE_SCHEMA
            or report.get("kind") != "desktop-candidate" or report.get("status") != "passed"
            or report.get("source_revision") != revision or not isinstance(report.get("profiles"), list)):
        raise ValueError(f"{manifest}: expected the frozen candidate manifest for {revision}")
    rows = report["profiles"]
    if ([row.get("profile") if isinstance(row, dict) else None for row in rows]
            != [entry["name"] for entry in desktop_profiles()]):
        raise ValueError(f"{manifest}: candidate profile matrix differs from the source")
    directory = candidate / "evidence" / f"desktop-evidence-{profile['name']}"
    selected = check_profile(archive, directory, revision, profile)
    if selected not in rows:
        raise ValueError(f"{manifest}: selected profile does not match its archive and CI receipts")
    return {"manifest_sha256": hashlib.sha256(raw).hexdigest(), "profile": selected}


def deployment_host(profile):
    host = host_identity()
    require_host(profile, host)
    host["version"] = platform.version()
    system = host["system"]
    if system == "Linux":
        release = platform.freedesktop_os_release()
        host["os_release"] = {key: release[key] for key in ("ID", "VERSION_ID", "VARIANT_ID") if key in release}
    elif system == "Darwin":
        # An arm64 process is native; an x86_64 process may be translated.
        if profile["machine"] == "x86_64":
            arm64 = subprocess.check_output(["/usr/sbin/sysctl", "-in", "hw.optional.arm64"],
                                            text=True, timeout=5).strip()
            if arm64 not in ("", "0"):
                raise ValueError("macOS deployment evidence requires a native, untranslated host profile")
        host["macos_version"] = platform.mac_ver()[0]
        host["macos_build"] = subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"],
                                                      text=True, timeout=5).strip()
    elif system == "FreeBSD":
        host["userland_release"] = subprocess.check_output(["/bin/freebsd-version", "-u"],
                                                           text=True, timeout=5).strip()
        require_host(profile, {**host, "release": host["userland_release"]})
    elif system == "Windows":
        import ctypes
        from ctypes import wintypes

        query = ctypes.WinDLL("kernel32", use_last_error=True).IsWow64Process2
        query.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT))
        query.restype = wintypes.BOOL
        process, native = wintypes.USHORT(), wintypes.USHORT()
        if not query(wintypes.HANDLE(-1), ctypes.byref(process), ctypes.byref(native)):
            raise ctypes.WinError(ctypes.get_last_error())
        # IMAGE_FILE_MACHINE_UNKNOWN for a native process, then AMD64 or ARM64.
        if process.value != 0 or native.value != {"x86_64": 0x8664, "aarch64": 0xAA64}[profile["machine"]]:
            raise ValueError("Windows deployment evidence requires a native, untranslated host profile")
        host["windows_version"] = list(sys.getwindowsversion().platform_version)
        host["windows_edition"] = platform.win32_edition()
    return host


@contextmanager
def qualification(path, kind):
    with path.open("x", encoding="utf-8") as receipt:
        report = {"schema": EVIDENCE_SCHEMA, "kind": kind, "status": "failed"}
        try:
            yield report
        except Exception as error:
            report["error"] = f"{type(error).__name__}: {error}"
            raise
        else:
            report["status"] = "passed"
        finally:
            json.dump(report, receipt, indent=2, sort_keys=True)
            receipt.write("\n")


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
            line = stream.readline(256)
        if line.endswith(b"\n"):
            return line.rstrip(b"\r\n")
        if process.poll() is not None:
            raise RuntimeError(f"node exited before readiness: {process.returncode}")
        time.sleep(0.05)
    raise RuntimeError("node did not report readiness")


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


def resolver_query(stream, wire_id, family, query, *, reverse=False):
    # Use the official frames directly: the public CLI can resolve localhost
    # without IPC and can supply a numeric fallback for an empty reverse reply.
    length = RESOLVER_REQUEST.size + len(query)
    request = RESOLVER_REQUEST.pack(length, 4, int(reverse), family, wire_id) + query
    stream.settimeout(5)
    stream.sendall(request)
    deadline = time.monotonic() + 8
    maximum = RESOLVER_MAX_NAME + 1 if reverse else (4 if family == socket.AF_INET else 16)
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
        if reverse:
            if not data.endswith(b"\0") or b"\0" in data[:-1] or size <= 1:
                raise RuntimeError("invalid RESOLVER PTR payload")
            answer = data[:-1].decode("ascii").removesuffix(".").lower()
            # ip_address also rejects IPv6 numeric answers masquerading as names.
            try:
                ipaddress.ip_address(answer)
            except ValueError:
                if not answer:
                    raise RuntimeError("empty RESOLVER PTR name")
            else:
                raise RuntimeError(f"numeric RESOLVER PTR payload: {answer}")
        else:
            if size != maximum:
                raise RuntimeError("wrong RESOLVER address family or payload width")
            answer = str(ipaddress.ip_address(data))
        if answer in answers:
            raise RuntimeError(f"duplicate RESOLVER answer: {answer}")
        answers.add(answer)
    raise RuntimeError("RESOLVER answer count exceeded the native result limit")


def native_resolver_results(family):
    try:
        if family is None:
            name, _ = socket.getnameinfo(("127.0.0.1", 0), socket.NI_NAMEREQD | socket.NI_NUMERICSERV)
            return {name.removesuffix(".").lower()}
        rows = socket.getaddrinfo("localhost", None, family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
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
           if not name.upper().startswith(("GNUNET_", "XDG_"))}
    env["PATH"] = os.pathsep.join((str(prefix / "bin"), os.defpath))
    return env


def verify_resolver_client(prefix, ipc, address, names, trace):
    config = ipc.parent / "resolver.conf"
    config.write_bytes(b"[resolver]\nUNIXPATH = " + os.fsencode(ipc / "resolver") + b"\n")
    result = subprocess.run(
        [prefix / "bin" / f"gnunet-resolver{EXE}", "-c", config, "--reverse", address],
        env=packaged_environment(prefix), stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
    )
    rows = result.stdout.decode("ascii", errors="backslashreplace").splitlines()
    expected = names or {address}
    success = (result.returncode == 0 and len(rows) == len(expected)
               and {row.removesuffix(".").lower() for row in rows} == expected)
    status = ("matched" if names else "numeric-fallback") if success else "mismatch"
    print(json.dumps({"probe": "gnunet-resolver", "query": address, "exit": result.returncode,
                      "stdout": rows, "stderr": result.stderr.decode("utf-8", errors="replace"),
                      "expected": sorted(expected), "status": status}),
          file=trace, flush=True)
    if not success:
        raise RuntimeError("shipped gnunet-resolver did not return the embedded service's reverse result")


def verify_resolver(process, prefix, ipc, log):
    endpoint = ipc / "resolver"
    with log.open("x", encoding="utf-8") as trace, socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(endpoint))
        if Path(os.fsdecode(stream.getpeername())) != endpoint or process.poll() is not None:
            raise RuntimeError("RESOLVER connection did not target the live node's private listener")
        if sys.platform == "linux":
            peer = struct.Struct("=iII")
            pid, uid, _ = peer.unpack(stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, peer.size))
            if pid != process.pid or uid != os.geteuid():
                raise RuntimeError("wrong RESOLVER listener process or owner")
        for index, (record, family) in enumerate((("A", socket.AF_INET), ("AAAA", socket.AF_INET6), ("PTR", None))):
            expected = native_resolver_results(family)
            reverse = family is None
            name = "127.0.0.1" if reverse else "localhost"
            observed = resolver_query(stream, bytes((0, 0xff, 0x80, index)), socket.AF_INET if reverse else family,
                                      ipaddress.ip_address(name).packed if reverse else b"localhost\0", reverse=reverse)
            # DNS-SD and DNS Client use queries for actual DNS records. Their
            # host's getnameinfo may supply a local alias without a DNS PTR.
            missing_dns_ptr = reverse and not observed and (WINDOWS or sys.platform == "darwin")
            if observed != expected and not missing_dns_ptr:
                status = "mismatch"
            else:
                status = "matched" if observed else "unavailable"
            print(json.dumps({"record": record, "query": name, "native": sorted(expected),
                              "resolver": sorted(observed), "status": status}), file=trace, flush=True)
            if status == "mismatch" or record == "A" and status != "matched":
                raise RuntimeError(f"RESOLVER {record} did not return the native loopback result; see {log}")
            if reverse:
                verify_resolver_client(prefix, ipc, name, observed, trace)
        if process.poll() is not None:
            raise RuntimeError("node exited during the RESOLVER checks")


def run_node(prefix, state, ipc, config, log, *, resolver_log=None):
    binary = prefix / "bin" / f"gnunet-node{EXE}"
    output = log.with_suffix(".stdout")
    errors = log.with_suffix(".stderr")
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            process = subprocess.Popen(
                [binary, "--state-directory", state, "--ipc-directory", ipc,
                 "--config", config, "--system-dns", "--tcp-bind", "127.0.0.1:0", "--udp4-bind", "127.0.0.1:0"],
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, creationflags=PROCESS_FLAGS,
            )
            try:
                line = ready_line(process, output)
                match = READY.fullmatch(line)
                if (match is None or match[1] == b"0" * 64
                        or any(not 0 < int(port) < 65536 for port in match.groups()[1:])):
                    raise RuntimeError(f"invalid node readiness: {line!r}")
                if resolver_log is not None:
                    verify_resolver(process, prefix, ipc, resolver_log)
                if process.poll() is not None:
                    raise RuntimeError("node exited before the stop request")
            finally:
                if process.poll() is None:
                    try:
                        process.send_signal(STOP_SIGNAL)
                        process.wait(timeout=20)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=10)
            if process.returncode != 0:
                raise RuntimeError(f"node did not retire cleanly: {process.returncode}")
        with output.open("rb") as stream:
            lines = stream.read(256).splitlines()
        if lines != [line, b"STOPPED"] or any(ipc.iterdir()):
            raise RuntimeError("node did not report retirement and remove its IPC endpoints")
        if not (state / "peer.key").is_file():
            raise RuntimeError("node did not persist its peer key")
        print(line.decode("ascii"), flush=True)
        return match[1]
    except (OSError, RuntimeError, subprocess.SubprocessError):
        for log_file in (output, errors):
            if log_file.is_file():
                with log_file.open("rb") as stream:
                    print(stream.read(16 * 1024).decode("utf-8", errors="replace"), file=sys.stderr)
        raise


def client(prefix, name, config, env, trace, *options):
    print(f"$ {shlex.join((name, *options))}", file=trace, flush=True)
    result = subprocess.run(
        [prefix / "bin" / f"{name}{EXE}", "-c", config, *options],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
    )
    print(f"exit={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}",
          file=trace, flush=True)
    if result.returncode != 0:
        raise RuntimeError(f"{name} exited with {result.returncode}: {result.stderr!r} {result.stdout!r}")
    return result.stdout.splitlines()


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


def retire_arm(process):
    if process.poll() is not None:
        return
    try:
        process.send_signal(STOP_SIGNAL)
        process.wait(timeout=15)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def arm_cycle(prefix, ipc, config, env, log, trace, *, initial):
    binary = prefix / "lib/gnunet/libexec" / f"gnunet-service-arm{EXE}"
    try:
        with log.open("wb") as output:
            process = subprocess.Popen(
                [binary, "-c", config], env=env, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT, creationflags=PROCESS_FLAGS,
            )
            try:
                wait_for_arm(process, ipc)
                options = ("-T", "20 s")
                stopped = b"statistics (binary='gnunet-service-statistics', status=stopped)"
                if stopped not in client(prefix, "gnunet-arm", config, env, trace, *options, "-q", "-I", "-a"):
                    raise RuntimeError("STATISTICS was not waiting for on-demand activation")

                def statistics(*arguments):
                    return client(prefix, "gnunet-statistics", config, env, trace, *STATISTIC, *arguments)

                if initial:
                    if statistics() or statistics("-p", VALUE):
                        raise RuntimeError("unexpected output from empty STATISTICS GET or persistent SET")
                rows = statistics()
                if rows != [f"{VALUE:>16}".encode("ascii")]:
                    raise RuntimeError(f"STATISTICS GET did not return the persistent value: {rows!r}")
                client(prefix, "gnunet-arm", config, env, trace, *options, "-e")
                if process.wait(timeout=20) != 0:
                    raise RuntimeError(f"ARM did not retire cleanly: {process.returncode}")
                if any(ipc.iterdir()):
                    raise RuntimeError("ARM did not remove its original IPC endpoints")
            except BaseException:
                try:
                    retire_arm(process)
                except (OSError, subprocess.SubprocessError) as error:
                    print(f"ARM cleanup: {error}", file=sys.stderr)
                raise
    except (OSError, RuntimeError, subprocess.SubprocessError):
        if log.is_file():
            with log.open("rb") as output:
                output.seek(max(0, log.stat().st_size - 16 * 1024))
                print(output.read(16 * 1024).decode("utf-8", errors="replace"), file=sys.stderr)
        raise


def verify_managed_statistics(prefix, work, logs):
    state, ipc, config = (work / name for name in ("arm-state", "arm-ipc", "arm.conf"))
    private_directories(state, ipc)
    data = prefix / "share/gnunet"
    # Select the installed defaults. Only the STATISTICS service belongs to this
    # profile, so unrelated default peer services cannot affect the check.
    config.write_bytes((data / "node.conf").read_bytes() + b"""
[PATHS]
GNUNET_HOME = $GNUNET_PACKAGE_STATE
GNUNET_USER_RUNTIME_DIR = $GNUNET_PACKAGE_IPC

[arm]
START_USER_SERVICES = YES

[statistics]
RUN_PER_USER = YES
""")
    env = packaged_environment(prefix)
    env.update(GNUNET_PREFIX=str(prefix), GNUNET_BASE_CONFIG=str(data / "config.d"),
               GNUNET_PACKAGE_STATE=str(state), GNUNET_PACKAGE_IPC=str(ipc))
    with (logs / "arm-clients.log").open("x", encoding="utf-8") as trace:
        for phase, initial in (("start", True), ("restart", False)):
            print(f"ARM {phase}", file=trace, flush=True)
            arm_cycle(prefix, ipc, config, env, logs / f"arm-{phase}.log", trace, initial=initial)
    print("Verified packaged ARM activation, STATISTICS persistence and retirement", flush=True)


def verify(prefix, logs):
    prefix = prefix.resolve(strict=True)
    binary = prefix / "bin" / f"gnunet-node{EXE}"
    for path in (binary, prefix / "bin" / f"gnunet-arm{EXE}",
                 prefix / "bin" / f"gnunet-resolver{EXE}",
                 prefix / "bin" / f"gnunet-statistics{EXE}",
                 prefix / "lib/gnunet/libexec" / f"gnunet-service-arm{EXE}",
                 prefix / "lib/gnunet/libexec" / f"gnunet-service-resolver{EXE}",
                 prefix / "lib/gnunet/libexec" / f"gnunet-service-statistics{EXE}",
                 prefix / "share/gnunet/config.d/00-paths.conf",
                 prefix / "share/gnunet/service/README.md", prefix / "share/doc/gnunet/LICENSE"):
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"missing staged file: {path}")
    # Unix socket paths must be short. macOS /tmp aliases the physical path.
    temp_root = None if WINDOWS else ("/private/tmp" if sys.platform == "darwin" else "/tmp")
    with TemporaryDirectory(prefix="gn-node-", dir=temp_root) as scratch:
        directory = Path(scratch).resolve(strict=True)
        state, ipc, config = (directory / name for name in ("state", "ipc", "probe.conf"))
        private_directories(state, ipc)
        shutil.copyfile(PROBE_CONFIG, config)
        original = run_node(prefix, state, ipc, config, logs / "start", resolver_log=logs / RESOLVER_LOG)
        if run_node(prefix, state, ipc, config, logs / "restart") != original:
            raise RuntimeError("restarted node changed identity")
        verify_managed_statistics(prefix, directory, logs)


def archive_owner(member):
    # System installs must not inherit ownership by the build runner's UID.
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


def windows_tar():
    return Path(os.environ["SystemRoot"]) / "System32/tar.exe"


def verify_archive(archive, work, evidence, *, env=None, stdout=None):
    extracted = work / "extracted"
    extracted.mkdir(mode=0o700)
    if WINDOWS:
        subprocess.run([windows_tar(), "-xf", archive, "-C", extracted], env=env, check=True)
    else:
        if not hasattr(tarfile, "data_filter"):
            raise RuntimeError("desktop archive extraction requires Python with tarfile.data_filter (3.11.4 or newer)")
        with tarfile.open(archive, "r:gz") as bundle:
            bundle.extractall(extracted, filter="data")
    # Windows console events reach only the node's group in this private console.
    subprocess.run(
        [sys.executable, "-I", "-B", Path(__file__).resolve(), "verify", extracted / "gnunet-node", evidence],
        env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NEW_CONSOLE if WINDOWS else 0, check=True,
    )


def package(target, output):
    extension = ".zip" if WINDOWS else ".tar.gz"
    if not output.name.endswith(extension):
        raise ValueError(f"expected a native {extension} output")
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(output):
        raise FileExistsError(output)
    evidence = evidence_directory(output)
    evidence.mkdir()
    with qualification(evidence / "package.json", PACKAGE_PROBE) as report, \
            TemporaryDirectory(prefix="package-", dir=output.parent) as temporary:
        revision = checkout_revision()
        report.update(target=target, source_revision=revision, host=host_identity())
        work = Path(temporary)
        prefix = work / "gnunet-node"
        archive = work / output.name
        subprocess.run(
            ["cargo", "xtask", "stage-node", "--output", prefix,
             "--target", target, "--jobs", os.environ.get("CARGO_BUILD_JOBS", "1")],
            cwd=ROOT, check=True,
        )
        if WINDOWS:
            subprocess.run([windows_tar(), "-caf", archive, "-C", work, prefix.name], check=True)
        else:
            with tarfile.open(archive, "w:gz", compresslevel=6) as bundle:
                bundle.add(prefix, arcname=prefix.name, filter=archive_owner)
        report["archive"] = archive_identity(archive)
        shutil.rmtree(prefix)
        verify_archive(archive, work, evidence)
        report["resolver_sha256"] = archive_identity(evidence / RESOLVER_LOG)["sha256"]
        if checkout_revision() != revision:
            raise ValueError("source revision changed during archive qualification")
        os.link(archive, output)
    print(f"Verified desktop archive: {output}", flush=True)


def service_command(archive):
    scripts = Path(__file__).resolve().parent
    if WINDOWS:
        return ["pwsh", "-NoProfile", "-NonInteractive", "-File", scripts / "desktop-service.ps1",
                "-Archive", archive]
    command = [sys.executable, "-I", "-B", scripts / "desktop-service.py", archive]
    return ["sudo", "-n", *command] if os.geteuid() != 0 else command


def run_service(command, log, *, env=None):
    with log.open("xb") as stream:
        child = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                               stderr=subprocess.STDOUT)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 16 * 1024))
        print(stream.read().decode("utf-8", errors="replace"), end="", flush=True)
    return child


def qualify_service(archive):
    archive = archive.absolute()
    evidence = evidence_directory(archive)
    log = evidence / "service.log"
    with qualification(evidence / "service.json", SERVICE_PROBE) as report:
        revision = checkout_revision()
        package_path = evidence / "package.json"
        package, package_sha256 = read_passed(package_path, PACKAGE_PROBE, revision)
        report["archive_before"] = archive_identity(archive)
        expect_archive(package.get("archive"), report["archive_before"], package_path)
        command = service_command(archive)
        report.update(target=package["target"], source_revision=revision,
                      package_receipt_sha256=package_sha256, argv=[str(arg) for arg in command])
        child = run_service(command, log)
        report["exit_code"] = child.returncode
        report["archive_after"] = archive_identity(archive)
        child.check_returncode()
        if report["archive_before"] != report["archive_after"]:
            raise RuntimeError("desktop archive changed during service qualification")
        if checkout_revision() != revision:
            raise ValueError("source revision changed during service qualification")


def qualify_deployment(candidate, profile_name, image_id, output):
    profiles = {profile["name"]: profile for profile in desktop_profiles()}
    if profile_name not in profiles:
        raise ValueError(f"unknown desktop profile: {profile_name}")
    profile = profiles[profile_name]
    if not 0 < len(image_id) <= 256 or not image_id.isprintable() or not image_id.strip():
        raise ValueError("expected a nonempty deployment image ID")
    candidate = candidate.resolve(strict=True)
    output = output.resolve()
    if (ROOT / "target" not in output.parents or output.is_relative_to(candidate)
            or candidate.is_relative_to(output)):
        raise ValueError("deployment evidence requires a new directory under target/ outside the candidate")
    revision = checkout_revision()
    host = deployment_host(profile)
    archive = candidate / "archives" / profile["archive"]
    require_file(archive)
    output.mkdir(mode=0o700)
    logs = output / "logs"
    logs.mkdir(mode=0o700)
    env = {name: value for name, value in os.environ.items()
           if not name.upper().startswith(("LD_", "DYLD_", "GNUNET_", "LISTEN_"))}
    with qualification(output / "deployment.json", DEPLOYMENT_PROBE) as report:
        report.update(source_revision=revision, target=profile["target"], profile=profile_name,
                      host=host, declared_image=image_id)
        with TemporaryDirectory(prefix="gnn-deploy-") as temporary:
            work = Path(temporary).resolve(strict=True)
            runtime_archive = work / archive.name
            shutil.copyfile(archive, runtime_archive)
            inputs = verify_deployment_inputs(candidate, runtime_archive, profile, revision)
            report["candidate"] = inputs
            if checkout_revision() != revision:
                raise ValueError("source revision changed before deployment qualification")
            with (logs / "foreground.log").open("xb") as stream:
                verify_archive(runtime_archive, work, logs, env=env, stdout=stream)
            report["foreground_exit_code"] = 0
            # Do not run privileged service commands if the foreground run changed the package.
            if archive_identity(runtime_archive) != inputs["profile"]["archive"]:
                raise ValueError("desktop archive changed during foreground qualification")
            service = run_service(service_command(runtime_archive), logs / "service.log", env=env)
            report["service_exit_code"] = service.returncode
            service.check_returncode()
            if archive_identity(runtime_archive) != inputs["profile"]["archive"]:
                raise ValueError("desktop archive changed during service qualification")
        if verify_deployment_inputs(candidate, archive, profile, revision) != inputs:
            raise ValueError("frozen candidate inputs changed during deployment qualification")
        if checkout_revision() != revision:
            raise ValueError("source revision changed during deployment qualification")
        report["logs"] = {path.name: archive_identity(path)["sha256"] for path in sorted(logs.iterdir())}
    print(f"Verified {profile_name} on deployment image {image_id}: {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("package")
    build.add_argument("--target", required=True)
    build.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("verify")
    check.add_argument("prefix", type=Path)
    check.add_argument("evidence", type=Path)
    service = commands.add_parser("qualify-service")
    service.add_argument("archive", type=Path)
    commands.add_parser("matrix")
    candidate = commands.add_parser("verify-candidate")
    candidate.add_argument("--revision", required=True)
    candidate.add_argument("--archives", required=True, type=Path)
    candidate.add_argument("--evidence", required=True, type=Path)
    intake = commands.add_parser("check-candidate", help="check a downloaded candidate against clean HEAD")
    intake.add_argument("root", type=Path, help="directory with desktop-candidate.json, archives/ and evidence/")
    deploy = commands.add_parser("qualify-deployment", help="test the exact archive on a disposable native image")
    deploy.add_argument("root", type=Path, help="downloaded candidate with the selected archive and CI receipts")
    deploy.add_argument("--profile", required=True, help="profile name from desktop-profiles.json / matrix")
    deploy.add_argument("--image-id", required=True, help="owner's label for the exact disposable image under test")
    deploy.add_argument("--output", type=Path, required=True, help="new evidence directory under target/")
    options = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("desktop archive tooling requires Python 3.11 or newer")
    if options.command == "package":
        package(options.target, options.output)
    elif options.command == "qualify-service":
        qualify_service(options.archive)
    elif options.command == "matrix":
        print(json.dumps({"include": desktop_profiles()}, separators=(",", ":")))
    elif options.command in ("verify-candidate", "check-candidate", "qualify-deployment"):
        try:
            if options.command == "verify-candidate":
                sys.stdout.buffer.write(candidate_manifest(options.archives, options.evidence, options.revision))
            elif options.command == "check-candidate":
                revision = check_candidate(options.root)
                print(f"Verified desktop candidate for {revision}")
            else:
                qualify_deployment(options.root, options.profile, options.image_id, options.output)
        except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
            parser.exit(1, f"Desktop candidate refused: {error}\n")
    else:
        verify(options.prefix, options.evidence)


if __name__ == "__main__":
    main()
