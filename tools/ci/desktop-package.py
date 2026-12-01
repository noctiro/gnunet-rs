#!/usr/bin/env python3
"""Build a desktop prefix and exercise the extracted native programs."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import stat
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
PROFILES = Path(__file__).with_name("desktop-profiles.json")
ROOT = Path(__file__).resolve().parents[2]
REVISION = re.compile(r"[0-9a-f]{40}")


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


def verify_candidate(archives, evidence, revision):
    if not REVISION.fullmatch(revision):
        raise ValueError("expected a full lowercase Git commit ID")
    profiles = desktop_profiles()
    same_entries(archives, {p["archive"] for p in profiles})
    same_entries(evidence, {f"desktop-evidence-{p['name']}" for p in profiles})
    result = []
    for profile in profiles:
        archive = archives / profile["archive"]
        require_file(archive)
        actual = archive_identity(archive)
        target = profile["target"]
        directory = evidence / f"desktop-evidence-{profile['name']}"
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"expected an evidence directory: {directory}")
        package_path = directory / "package.json"
        package, package_sha256 = read_passed(package_path, PACKAGE_PROBE, revision, target)
        expect_archive(package.get("archive"), actual, package_path)
        host = package.get("host")
        if not isinstance(host, dict):
            raise ValueError(f"{package_path}: missing native host")
        machine = str(host.get("machine", "")).lower()
        machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
        release = host.get("release")
        if (host.get("system") != profile["system"] or machine != profile["machine"]
                or not isinstance(release, str) or not release
                or ("release" in profile and not re.fullmatch(
                    rf"{re.escape(profile['release'])}-RELEASE(?:-p[0-9]+)?", release))):
            raise ValueError(f"{package_path}: wrong native host for {profile['name']}: {host!r}")
        service_path = directory / "service.json"
        service, service_sha256 = read_passed(service_path, SERVICE_PROBE, revision, target)
        if service.get("package_receipt_sha256") != package_sha256:
            raise ValueError(f"{service_path}: service probe did not use the supplied package receipt")
        if type(service.get("exit_code")) is not int or service["exit_code"] != 0:
            raise ValueError(f"{service_path}: service probe did not exit successfully")
        for field in ("archive_before", "archive_after"):
            expect_archive(service.get(field), actual, service_path)
        result.append({"profile": profile["name"], "host": host, "archive": actual,
                       "receipts": {"package.json": package_sha256, "service.json": service_sha256}})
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


def run_node(binary, state, ipc, config, log):
    output = log.with_suffix(".stdout")
    errors = log.with_suffix(".stderr")
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            process = subprocess.Popen(
                [binary, "--state-directory", state, "--ipc-directory", ipc,
                 "--config", config, "--tcp-bind", "127.0.0.1:0", "--udp4-bind", "127.0.0.1:0"],
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, creationflags=PROCESS_FLAGS,
            )
            try:
                line = ready_line(process, output)
                match = READY.fullmatch(line)
                if (match is None or match[1] == b"0" * 64
                        or any(not 0 < int(port) < 65536 for port in match.groups()[1:])):
                    raise RuntimeError(f"invalid node readiness: {line!r}")
                process.send_signal(STOP_SIGNAL)
                if process.wait(timeout=20) != 0:
                    raise RuntimeError(f"node did not retire cleanly: {process.returncode}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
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
    env = {name: value for name, value in os.environ.items()
           if not name.upper().startswith(("GNUNET_", "XDG_"))}
    env.update(GNUNET_PREFIX=str(prefix), GNUNET_BASE_CONFIG=str(data / "config.d"),
               GNUNET_PACKAGE_STATE=str(state), GNUNET_PACKAGE_IPC=str(ipc),
               PATH=os.pathsep.join((str(prefix / "bin"), os.defpath)))
    with (logs / "arm-clients.log").open("x", encoding="utf-8") as trace:
        for phase, initial in (("start", True), ("restart", False)):
            print(f"ARM {phase}", file=trace, flush=True)
            arm_cycle(prefix, ipc, config, env, logs / f"arm-{phase}.log", trace, initial=initial)
    print("Verified packaged ARM activation, STATISTICS persistence and retirement", flush=True)


def verify(prefix, logs):
    prefix = prefix.resolve(strict=True)
    binary = prefix / "bin" / f"gnunet-node{EXE}"
    for path in (binary, prefix / "bin" / f"gnunet-arm{EXE}",
                 prefix / "bin" / f"gnunet-statistics{EXE}",
                 prefix / "lib/gnunet/libexec" / f"gnunet-service-arm{EXE}",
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
        original = run_node(binary, state, ipc, config, logs / "start")
        if run_node(binary, state, ipc, config, logs / "restart") != original:
            raise RuntimeError("restarted node changed identity")
        verify_managed_statistics(prefix, directory, logs)


def archive_owner(member):
    # System installs must not inherit ownership by the build runner's UID.
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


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
    tar = Path(os.environ["SystemRoot"]) / "System32/tar.exe" if WINDOWS else "tar"
    with qualification(evidence / "package.json", PACKAGE_PROBE) as report, \
            TemporaryDirectory(prefix="package-", dir=output.parent) as temporary:
        revision = checkout_revision()
        report.update(target=target, source_revision=revision,
                      host={"system": platform.system(), "machine": platform.machine(),
                            "release": platform.release()})
        work = Path(temporary)
        prefix = work / "gnunet-node"
        archive = work / output.name
        subprocess.run(
            ["cargo", "xtask", "stage-node", "--output", prefix,
             "--target", target, "--jobs", os.environ.get("CARGO_BUILD_JOBS", "1")],
            cwd=ROOT, check=True,
        )
        if WINDOWS:
            subprocess.run([tar, "-caf", archive, "-C", work, prefix.name], check=True)
        else:
            with tarfile.open(archive, "w:gz", compresslevel=6) as bundle:
                bundle.add(prefix, arcname=prefix.name, filter=archive_owner)
        report["archive"] = archive_identity(archive)
        shutil.rmtree(prefix)
        subprocess.run([tar, "-xf", archive, "-C", work], check=True)
        if WINDOWS:
            # A console event reaches only the node's group in this private console.
            subprocess.run(
                [sys.executable, "-B", __file__, "verify", prefix, evidence],
                stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr,
                creationflags=subprocess.CREATE_NEW_CONSOLE, check=True,
            )
        else:
            verify(prefix, evidence)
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
        with log.open("xb") as stream:
            child = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stream,
                                   stderr=subprocess.STDOUT)
        report["exit_code"] = child.returncode
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 16 * 1024))
            print(stream.read().decode("utf-8", errors="replace"), end="", flush=True)
        report["archive_after"] = archive_identity(archive)
        child.check_returncode()
        if report["archive_before"] != report["archive_after"]:
            raise RuntimeError("desktop archive changed during service qualification")
        if checkout_revision() != revision:
            raise ValueError("source revision changed during service qualification")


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
    options = parser.parse_args()
    if options.command == "package":
        package(options.target, options.output)
    elif options.command == "qualify-service":
        qualify_service(options.archive)
    elif options.command == "matrix":
        print(json.dumps({"include": desktop_profiles()}, separators=(",", ":")))
    elif options.command in ("verify-candidate", "check-candidate"):
        try:
            if options.command == "verify-candidate":
                sys.stdout.buffer.write(candidate_manifest(options.archives, options.evidence, options.revision))
            else:
                revision = check_candidate(options.root)
                print(f"Verified desktop candidate for {revision}")
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.exit(1, f"Desktop candidate refused: {error}\n")
    else:
        verify(options.prefix, options.evidence)


if __name__ == "__main__":
    main()
