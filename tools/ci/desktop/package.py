#!/usr/bin/env python3
"""Build, verify and qualify desktop archives on native hosts."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

import foreground_evidence
from package_layout import ARCHIVE_ROOT, archive_programs, extract_tar
from service_evidence import validate_service_log


WINDOWS = os.name == "nt"
EVIDENCE_SCHEMA = 12
DEPLOYMENT_PROBE = "desktop-archive-deployment-probe"
SERVICE_LOG = "service.log"
DEPLOYMENT_RECEIPT = "deployment.json"
FOREGROUND = "foreground"
CANDIDATE_MANIFEST = "desktop-candidate.json"
PROFILES = Path(__file__).with_name("profiles.json")
DESKTOP_ARCHITECTURES = ("x86_64", "aarch64")
DESKTOP_TARGETS = {
    "unknown-linux-gnu": ("Linux", DESKTOP_ARCHITECTURES),
    "apple-darwin": ("Darwin", DESKTOP_ARCHITECTURES),
    "pc-windows-msvc": ("Windows", DESKTOP_ARCHITECTURES),
    "unknown-freebsd": ("FreeBSD", ("x86_64",)),
}
ROOT = Path(__file__).resolve().parents[3]
REVISION = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
RECEIPT_LIMIT = 64 * 1024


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


def diagnostics_directory(archive):
    return archive.with_name(archive.name + ".logs")


def profile_result_path(archive):
    return archive.with_name(archive.name + ".profile.json")


def foreground_result_path(archive):
    return archive.with_name(archive.name + ".foreground.json")


def archive_identity(archive):
    with archive.open("rb") as stream:
        return {"name": archive.name, "bytes": os.fstat(stream.fileno()).st_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def desktop_profiles(path=PROFILES):
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty desktop profile matrix")
    target_systems = {f"{machine}-{suffix}": system for suffix, (system, machines) in DESKTOP_TARGETS.items()
                      for machine in machines}
    profiles = []
    names = set()
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("target", "runner")):
            raise ValueError(f"expected a desktop target and runner: {row!r}")
        name = row["target"]
        system = target_systems.get(name)
        if system is None or not re.fullmatch(r"[a-zA-Z0-9_.-]+", row["runner"]):
            raise ValueError(f"unsupported desktop target or runner: {row!r}")
        machine = name.partition("-")[0]
        freebsd = system == "FreeBSD"
        fields = {"runner", "target", "release"} if freebsd else {"runner", "target"}
        if row.keys() != fields:
            raise ValueError(f"invalid fields for desktop target {name}: {sorted(row)}")
        if freebsd:
            release = row["release"]
            if not isinstance(release, str) or not re.fullmatch(r"[0-9]+\.[0-9]+", release):
                raise ValueError(f"invalid FreeBSD release: {release!r}")
            name += f"-{release}"
        if name in names:
            raise ValueError(f"duplicate desktop profile: {name!r}")
        names.add(name)
        extension = "zip" if system == "Windows" else "tar.gz"
        archive = f"gnunet-node-{name}.{extension}"
        base = "target/ci/freebsd/desktop" if freebsd else "target/ci/desktop"
        profiles.append({**row, "system": system, "machine": machine, "name": name,
                         "archive": archive, "path": f"{base}/{archive}"})
    missing = target_systems.keys() - {profile["target"] for profile in profiles}
    if missing:
        raise ValueError("missing required desktop targets: " + ", ".join(sorted(missing)))
    return profiles


def archive_profile(archive):
    for profile in desktop_profiles():
        if archive.name == profile["archive"]:
            return profile
    raise ValueError(f"unknown desktop profile archive: {archive.name}")


def desktop_profile(name):
    for profile in desktop_profiles():
        if profile["name"] == name:
            return profile
    raise ValueError(f"unknown desktop profile: {name}")


def regular_mode(path, kind):
    info = path.lstat()
    # In particular, Windows junctions can have ordinary directory mode.
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return kind(info.st_mode) and not reparse


def require_directory(directory):
    if not regular_mode(directory, stat.S_ISDIR):
        raise ValueError(f"expected a candidate directory: {directory}")


def same_entries(directory, expected):
    require_directory(directory)
    actual = {path.name for path in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"{directory}: missing {sorted(expected - actual)!r}; "
                         f"unexpected {sorted(actual - expected)!r}")


def require_file(path, *, nonempty=True):
    if not regular_mode(path, stat.S_ISREG) or (nonempty and path.stat().st_size == 0):
        raise ValueError(f"expected a {'nonempty ' if nonempty else ''}regular file: {path}")


def read_receipt(path):
    require_file(path)
    with path.open("rb") as stream:
        raw = stream.read(RECEIPT_LIMIT + 1)
    if len(raw) > RECEIPT_LIMIT:
        raise ValueError(f"oversized receipt: {path}")
    return raw


def require_digest(value, subject):
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError(f"expected the separately recorded lowercase {subject} SHA-256")


def read_verified_receipt(path, sha256, subject):
    require_digest(sha256, subject)
    raw = read_receipt(path)
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError(f"{path}: {subject} does not match the separately recorded SHA-256")
    return raw


def passed_receipt(raw, path, kind, revision, target):
    report = json.loads(raw)
    if (not isinstance(report, dict) or type(report.get("schema")) is not int
            or report["schema"] != EVIDENCE_SCHEMA or report.get("kind") != kind
            or report.get("target") != target or report.get("status") != "passed"
            or "error" in report):
        raise ValueError(f"{path}: no passing {kind} receipt")
    if report.get("source_revision") != revision:
        raise ValueError(f"{path}: receipt source revision does not match {revision}")
    return report


def require_archive(archive, expected):
    require_file(archive)
    if archive_identity(archive) != expected:
        raise ValueError(f"{archive}: the archive does not match its qualified identity")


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


def check_foreground(directory, profile, archive=None):
    system = profile["system"]
    return check_foreground_logs(directory, system, archive_programs(archive, system))


def check_foreground_logs(directory, system, runtime_programs):
    observed = validate_foreground(directory, system, runtime_programs)
    digests = {name: archive_identity(directory / name)["sha256"] for name in sorted(foreground_evidence.LOGS)}
    return {"logs_sha256": digests, "observed": observed}


def validate_foreground(directory, system, runtime_programs):
    same_entries(directory, foreground_evidence.LOGS)
    for name in foreground_evidence.LOGS:
        require_file(directory / name, nonempty=name in foreground_evidence.OBSERVATIONS)
    return foreground_evidence.validate(directory, system, runtime_programs=runtime_programs)


def check_service_log(log):
    require_file(log)
    return {"log_sha256": archive_identity(log)["sha256"], "observed": validate_service_log(log)}


@dataclass(frozen=True)
class VerifiedProfile:
    archive: Path
    system: str
    manifest_entry: dict


def candidate_report(entries, revision):
    return {"schema": EVIDENCE_SCHEMA, "kind": "desktop-candidate", "status": "passed",
            "source_revision": revision, "profiles": list(entries)}


def read_profile_result(path, profile, revision):
    result = json.loads(read_receipt(path))
    if not isinstance(result, dict) or result.pop("source_revision", None) != revision:
        raise ValueError(f"{path}: profile result does not match candidate revision {revision}")
    return profile_entry(result, profile, path)


def profile_entry(result, profile, path):
    if (not isinstance(result, dict) or result.keys() != {"profile", "host", "archive"}
            or result["profile"] != profile["name"]):
        raise ValueError(f"{path}: expected result for profile {profile['name']}")
    require_host(profile, result["host"])
    archive = result["archive"]
    if (not isinstance(archive, dict) or archive.keys() != {"name", "bytes", "sha256"}
            or archive["name"] != profile["archive"] or type(archive["bytes"]) is not int or archive["bytes"] <= 0):
        raise ValueError(f"{path}: invalid archive identity for profile {profile['name']}")
    require_digest(archive["sha256"], "archive")
    return result


def assemble_candidate(directory, revision):
    targets = [(profile_result_path(directory / profile["archive"]), profile) for profile in desktop_profiles()]
    same_entries(directory, {path.name for path, _ in targets})
    entries = (read_profile_result(path, profile, revision) for path, profile in targets)
    return manifest_bytes(candidate_report(entries, revision))


def manifest_bytes(report):
    return (json.dumps(report, indent=2) + "\n").encode("utf-8")


@dataclass(frozen=True)
class CandidateManifest:
    root: Path
    sha256: str
    profiles: dict

    @property
    def path(self):
        return self.root / CANDIDATE_MANIFEST

    def deployment_reference(self, profile: VerifiedProfile):
        return {"manifest_sha256": self.sha256, "profile": profile.manifest_entry}


def read_candidate(root, manifest_sha256, revision):
    require_directory(root)
    path = root / CANDIDATE_MANIFEST
    report = passed_receipt(
        read_verified_receipt(path, manifest_sha256, "candidate manifest"), path, "desktop-candidate", revision, None,
    )
    profiles = desktop_profiles()
    rows = report.get("profiles")
    if (report.keys() != {"schema", "kind", "status", "source_revision", "profiles"}
            or not isinstance(rows, list) or len(rows) != len(profiles)):
        raise ValueError(f"{path}: candidate profile matrix differs from the source")
    return CandidateManifest(
        root, manifest_sha256,
        {profile["name"]: profile_entry(row, profile, path) for row, profile in zip(rows, profiles, strict=True)},
    )


def candidate_archives(manifest):
    directory = manifest.root / "archives"
    same_entries(directory, {row["archive"]["name"] for row in manifest.profiles.values()})
    return directory


def check_candidate(root, manifest_sha256):
    revision = checkout_revision()
    manifest = read_candidate(root, manifest_sha256, revision)
    archives = candidate_archives(manifest)
    for row in manifest.profiles.values():
        archive = row["archive"]
        require_archive(archives / archive["name"], archive)
    if checkout_revision() != revision:
        raise ValueError("source revision changed during candidate intake")
    return revision


def verify_deployment_inputs(manifest, archive, profile):
    entry = manifest.profiles[profile["name"]]
    require_archive(archive, entry["archive"])
    system = profile["system"]
    return VerifiedProfile(archive, system, entry)


def native_host(profile):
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
                raise ValueError("macOS qualification requires a native, untranslated host profile")
        host["macos_version"] = platform.mac_ver()[0]
        host["macos_build"] = subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"],
                                                      text=True, timeout=5).strip()
    elif system == "FreeBSD":
        host["userland_release"] = subprocess.check_output(["/bin/freebsd-version", "-u"],
                                                           text=True, timeout=5).strip()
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
            raise ValueError("Windows qualification requires a native, untranslated host profile")
        host["windows_version"] = list(sys.getwindowsversion().platform_version)
        host["windows_edition"] = platform.win32_edition()
    require_deployment_host(profile, host)
    return host


def require_deployment_host(profile, host):
    require_host(profile, host)

    def nonempty(value):
        return isinstance(value, str) and bool(value.strip())

    system = profile["system"]
    valid = nonempty(host.get("version"))
    match system:
        case "Linux":
            release = host.get("os_release")
            valid &= (isinstance(release, dict) and "ID" in release
                      and release.keys() <= {"ID", "VERSION_ID", "VARIANT_ID"}
                      and all(map(nonempty, release.values())))
        case "Darwin":
            valid &= nonempty(host.get("macos_version")) and nonempty(host.get("macos_build"))
        case "FreeBSD":
            require_host(profile, {**host, "release": host.get("userland_release")})
        case "Windows":
            version = host.get("windows_version")
            valid &= (isinstance(version, list) and len(version) == 3
                      and all(type(field) is int and field >= 0 for field in version)
                      and version[0] > 0 and version[2] > 0 and nonempty(host.get("windows_edition")))
    if not valid:
        raise ValueError(f"incomplete native deployment host identity for {profile['name']}")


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


def archive_owner(member):
    # System installs must not inherit ownership by the build runner's UID.
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


def windows_tar():
    return Path(os.environ["SystemRoot"]) / "System32/tar.exe"


def verify_archive(archive, work, evidence, system, *, env=None):
    extracted = work / "extracted"
    extracted.mkdir(mode=0o700)
    if WINDOWS:
        programs = archive_programs(archive, system)
        subprocess.run([windows_tar(), "-xf", archive, "-C", extracted], env=env, check=True)
    else:
        programs = extract_tar(archive, extracted, system)
    # Windows console events reach only the node's group in this private console.
    run_logged(
        [sys.executable, "-I", "-B", Path(__file__).resolve().parent, "probe-foreground",
         extracted / ARCHIVE_ROOT, "--logs", evidence],
        evidence / foreground_evidence.CONSOLE, env=env,
        creationflags=subprocess.CREATE_NEW_CONSOLE if WINDOWS else 0,
    ).check_returncode()
    return programs


def package(output, *, defer_service=False):
    profile = archive_profile(output)
    system = profile["system"]
    if defer_service and system != "FreeBSD":
        raise ValueError("only the FreeBSD guest splits foreground and service qualification")
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    result = foreground_result_path(output) if defer_service else profile_result_path(output)
    for path in (output, result):
        if os.path.lexists(path):
            raise FileExistsError(path)
    diagnostics = diagnostics_directory(output)
    logs = diagnostics / FOREGROUND
    logs.mkdir(mode=0o700, parents=True)
    revision = checkout_revision()
    host = native_host(profile)
    with TemporaryDirectory(prefix="package-", dir=output.parent) as temporary:
        work = Path(temporary)
        prefix = work / ARCHIVE_ROOT
        archive = work / output.name
        subprocess.run(
            ["cargo", "xtask", "stage-node", "--output", prefix,
             "--target", profile["target"], "--jobs", os.environ.get("CARGO_BUILD_JOBS", "1")],
            cwd=ROOT, check=True,
        )
        if WINDOWS:
            subprocess.run([windows_tar(), "-caf", archive, "-C", work, prefix.name], check=True)
        else:
            with tarfile.open(archive, "w:gz", compresslevel=6) as bundle:
                bundle.add(prefix, arcname=prefix.name, filter=archive_owner)
        identity = archive_identity(archive)
        shutil.rmtree(prefix)
        programs = verify_archive(archive, work, logs, system)
        validate_foreground(logs, system, programs)
        require_archive(archive, identity)
        if not defer_service:
            exercise_service(archive, diagnostics / SERVICE_LOG)
            require_archive(archive, identity)
        if checkout_revision() != revision:
            raise ValueError("source revision changed during archive qualification")
        os.link(archive, output)
    write_profile_result(result, revision, {"profile": profile["name"], "host": host, "archive": identity})
    print(f"{'Foreground verified' if defer_service else 'Verified'} desktop archive: {output}", flush=True)


def write_profile_result(path, revision, entry):
    with path.open("xb") as result:
        result.write(manifest_bytes({"source_revision": revision, **entry}))


def service_command(archive):
    scripts = Path(__file__).resolve().parent
    if WINDOWS:
        return ["pwsh", "-NoProfile", "-NonInteractive", "-File", scripts / "service_windows.ps1",
                "-Archive", archive]
    command = [sys.executable, "-I", "-B", scripts / "service_unix.py", archive]
    return ["sudo", "-n", *command] if os.geteuid() != 0 else command


def run_logged(command, log, *, env=None, creationflags=0):
    with log.open("xb") as stream:
        child = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                               stderr=subprocess.STDOUT, creationflags=creationflags)
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 16 * 1024))
        print(stream.read().decode("utf-8", errors="replace"), end="", flush=True)
    return child


def exercise_service(archive, log, *, env=None):
    run_logged(service_command(archive), log, env=env).check_returncode()
    return validate_service_log(log)


def qualify_service(archive):
    """Finish qualification in the FreeBSD guest's separate root process."""
    archive = archive.absolute()
    profile = archive_profile(archive)
    revision = checkout_revision()
    host = native_host(profile)
    foreground = foreground_result_path(archive)
    entry = read_profile_result(foreground, profile, revision)
    if entry["host"] != host:
        raise ValueError(f"{foreground}: the build and service checks must use the same native host")
    identity = entry["archive"]
    require_archive(archive, identity)
    exercise_service(archive, diagnostics_directory(archive) / SERVICE_LOG)
    require_archive(archive, identity)
    if checkout_revision() != revision:
        raise ValueError("source revision changed during service qualification")
    write_profile_result(profile_result_path(archive), revision, entry)
    foreground.unlink()
    print(f"Verified desktop archive: {archive}", flush=True)


def deployment_profile(profile_name, image_id):
    profile = desktop_profile(profile_name)
    require_image_id(image_id)
    return profile


def require_image_id(image_id):
    if (not isinstance(image_id, str) or not 0 < len(image_id) <= 256
            or not image_id.isprintable() or not image_id.strip()):
        raise ValueError("expected a nonempty deployment image ID")


def deployment_archive(candidate, profile):
    require_directory(candidate)
    archives = candidate / "archives"
    require_directory(archives)
    archive = archives / profile["archive"]
    require_file(archive)
    return archive


def read_deployment(evidence, profile, image_id, receipt_sha256, revision):
    require_directory(evidence)
    receipt = evidence / DEPLOYMENT_RECEIPT
    raw = read_verified_receipt(receipt, receipt_sha256, "deployment receipt")
    report = passed_receipt(raw, receipt, DEPLOYMENT_PROBE, revision, profile["target"])
    same_entries(evidence, {DEPLOYMENT_RECEIPT, FOREGROUND, SERVICE_LOG})
    if report.get("profile") != profile["name"] or report.get("declared_image") != image_id:
        raise ValueError(f"{receipt}: wrong desktop profile or deployment image")
    require_deployment_host(profile, report.get("host"))
    for field in ("foreground_exit_code", "service_exit_code"):
        if type(report.get(field)) is not int or report[field] != 0:
            raise ValueError(f"{receipt}: {field} does not record successful completion")
    return report


def check_deployment_evidence(evidence, report, manifest, verified):
    if report.get("candidate") != manifest.deployment_reference(verified):
        raise ValueError(f"{evidence}: deployment evidence does not match the frozen candidate inputs")
    programs = archive_programs(verified.archive, verified.system)
    foreground = check_foreground_logs(evidence / FOREGROUND, verified.system, programs)
    if (report.get("foreground") != foreground
            or report.get("service") != check_service_log(evidence / SERVICE_LOG)):
        raise ValueError(f"{evidence / DEPLOYMENT_RECEIPT}: deployment evidence does not match the receipt")


def check_deployment(candidate, profile_name, image_id, evidence, receipt_sha256, manifest_sha256):
    profile = deployment_profile(profile_name, image_id)
    revision = checkout_revision()
    manifest = read_candidate(candidate, manifest_sha256, revision)
    report = read_deployment(evidence, profile, image_id, receipt_sha256, revision)
    archive = deployment_archive(candidate, profile)
    verified = verify_deployment_inputs(manifest, archive, profile)
    check_deployment_evidence(evidence, report, manifest, verified)
    if checkout_revision() != revision:
        raise ValueError("source revision changed during deployment evidence intake")
    return revision


def deployment_index(evidence, profiles, index_sha256):
    same_entries(evidence, {"index.json", *profiles})
    path = evidence / "index.json"
    rows = json.loads(read_verified_receipt(path, index_sha256, "deployment index"))
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected a list of deployment receipts")
    selected = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {"profile", "image_id", "receipt_sha256"}:
            raise ValueError(f"{path}: expected profile, image_id and receipt_sha256 fields")
        name = row["profile"]
        if not isinstance(name, str) or name not in profiles or name in selected:
            raise ValueError(f"{path}: unexpected or repeated deployment profile: {name!r}")
        require_image_id(row["image_id"])
        require_digest(row["receipt_sha256"], "deployment receipt")
        selected[name] = row
    if missing := profiles.keys() - selected.keys():
        raise ValueError(f"{path}: missing deployment profiles: {sorted(missing)!r}")
    return selected


def check_deployments(candidate, evidence, manifest_sha256, index_sha256):
    revision = checkout_revision()
    manifest = read_candidate(candidate, manifest_sha256, revision)
    profiles = {profile["name"]: profile for profile in desktop_profiles()}
    indexed = deployment_index(evidence, profiles, index_sha256)
    archives = candidate_archives(manifest)
    checked = []
    for name, profile in profiles.items():
        archive = archives / profile["archive"]
        selection = verify_deployment_inputs(manifest, archive, profile)
        expected = indexed[name]
        directory = evidence / name
        receipt = read_deployment(directory, profiles[name], expected["image_id"], expected["receipt_sha256"], revision)
        check_deployment_evidence(directory, receipt, manifest, selection)
        checked.append({**expected, "host": receipt["host"]})
    if checkout_revision() != revision:
        raise ValueError("source revision changed during deployment evidence intake")
    return {"schema": EVIDENCE_SCHEMA, "kind": "desktop-deployments", "status": "passed",
            "source_revision": revision, "candidate_manifest_sha256": manifest.sha256,
            "deployment_index_sha256": index_sha256, "profiles": checked}


def qualify_deployment(candidate, profile_name, image_id, output, manifest_sha256):
    profile = deployment_profile(profile_name, image_id)
    require_directory(candidate)
    candidate = candidate.resolve(strict=True)
    output = output.resolve()
    if (ROOT / "target" not in output.parents or output.is_relative_to(candidate)
            or candidate.is_relative_to(output)):
        raise ValueError("deployment evidence requires a new directory under target/ outside the candidate")
    revision = checkout_revision()
    manifest = read_candidate(candidate, manifest_sha256, revision)
    host = native_host(profile)
    archive = deployment_archive(candidate, profile)
    output.mkdir(mode=0o700)
    logs = output / FOREGROUND
    logs.mkdir(mode=0o700)
    env = {name: value for name, value in os.environ.items()
           if not name.upper().startswith(("LD_", "DYLD_", "GNUNET_", "LISTEN_"))}
    receipt = output / DEPLOYMENT_RECEIPT
    with qualification(receipt, DEPLOYMENT_PROBE) as report:
        report.update(source_revision=revision, target=profile["target"], profile=profile_name,
                      host=host, declared_image=image_id)
        with TemporaryDirectory(prefix="gnn-deploy-") as temporary:
            work = Path(temporary).resolve(strict=True)
            runtime_archive = work / archive.name
            shutil.copyfile(archive, runtime_archive)
            verified = verify_deployment_inputs(manifest, runtime_archive, profile)
            inputs = manifest.deployment_reference(verified)
            report["candidate"] = inputs
            if checkout_revision() != revision:
                raise ValueError("source revision changed before deployment qualification")
            programs = verify_archive(verified.archive, work, logs, verified.system, env=env)
            report["foreground"] = check_foreground_logs(logs, verified.system, programs)
            report["foreground_exit_code"] = 0
            # Do not run privileged service commands if the foreground run changed the package.
            identity = verified.manifest_entry["archive"]
            require_archive(runtime_archive, identity)
            service_log = output / SERVICE_LOG
            observed = exercise_service(runtime_archive, service_log, env=env)
            report["service_exit_code"] = 0
            report["service"] = {"log_sha256": archive_identity(service_log)["sha256"], "observed": observed}
            require_archive(runtime_archive, identity)
        read_verified_receipt(manifest.path, manifest.sha256, "candidate manifest")
        require_archive(archive, identity)
        if checkout_revision() != revision:
            raise ValueError("source revision changed during deployment qualification")
    checked_sha256 = archive_identity(receipt)["sha256"]
    print(f"Verified {profile_name} on deployment image {image_id}: {output}", flush=True)
    print(f"Deployment receipt SHA-256: {checked_sha256}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("package")
    build.add_argument("--output", type=Path, required=True, help="output path with the profile's archive filename")
    build.add_argument("--defer-service", action="store_true", help="hand off service qualification to the FreeBSD guest root")
    service = commands.add_parser("qualify-service", help="finish a deferred service qualification")
    service.add_argument("archive", type=Path)
    foreground = commands.add_parser("probe-foreground", help="run the extracted desktop archive's foreground probe")
    foreground.add_argument("prefix", type=Path, help="extracted node installation")
    foreground.add_argument("--logs", type=Path, required=True, help="private log directory")
    commands.add_parser("matrix")
    host = commands.add_parser("check-host", help="check the running host against a desktop profile")
    host.add_argument("profile", help="profile name from the desktop matrix")
    candidate = commands.add_parser("assemble-candidate", help="assemble the manifest from native profile results")
    candidate.add_argument("profiles", type=Path, help="directory of qualified desktop profile results")
    intake = commands.add_parser("check-candidate", help="check a downloaded candidate against clean HEAD")
    intake.add_argument("root", type=Path, help="directory with desktop-candidate.json and archives/")
    deploy = commands.add_parser("qualify-deployment", help="test the exact archive on a disposable native image")
    check = commands.add_parser("check-deployment", help="verify frozen deployment evidence without running it")
    check_all = commands.add_parser("check-deployments", help="verify every required desktop image receipt")
    check_all.add_argument("root", type=Path, help="downloaded candidate with all archives")
    check_all.add_argument("--evidence", type=Path, required=True, help="deployment index and per-profile directories")
    check_all.add_argument("--index-sha256", required=True, help="SHA-256 recorded separately by the evidence collector")
    for command in (intake, deploy, check, check_all):
        command.add_argument("--manifest-sha256", required=True, help="SHA-256 from the original CI run summary")
    for command in (deploy, check):
        command.add_argument("root", type=Path, help="downloaded candidate with the selected archive")
        command.add_argument("--profile", required=True, help="profile name from profiles.json / matrix")
        command.add_argument("--image-id", required=True, help="owner's label for the exact disposable image under test")
    deploy.add_argument("--output", type=Path, required=True, help="new evidence directory under target/")
    check.add_argument("--evidence", type=Path, required=True, help="recorded deployment.json and its logs/")
    check.add_argument("--receipt-sha256", required=True, help="separately recorded SHA-256 from qualify-deployment")
    options = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("desktop archive tooling requires Python 3.11 or newer")
    try:
        if options.command == "package":
            package(options.output, defer_service=options.defer_service)
        elif options.command == "qualify-service":
            qualify_service(options.archive)
        elif options.command == "probe-foreground":
            from foreground_probe import exercise

            exercise(options.prefix, options.logs)
        elif options.command == "matrix":
            print(json.dumps({"include": desktop_profiles()}, separators=(",", ":")))
        elif options.command == "check-host":
            observed = native_host(desktop_profile(options.profile))
            print(f"Native {options.profile}: {observed['system']} {observed['machine']} {observed['release']}")
        elif options.command == "assemble-candidate":
            sys.stdout.buffer.write(assemble_candidate(options.profiles, checkout_revision()))
        elif options.command == "check-candidate":
            revision = check_candidate(options.root, options.manifest_sha256)
            print(f"Verified desktop candidate for {revision}")
        elif options.command == "check-deployment":
            revision = check_deployment(options.root, options.profile, options.image_id,
                                        options.evidence, options.receipt_sha256, options.manifest_sha256)
            print(f"Verified deployment evidence for {options.profile} on {options.image_id} at {revision}")
        elif options.command == "check-deployments":
            sys.stdout.buffer.write(manifest_bytes(check_deployments(options.root, options.evidence,
                                                                    options.manifest_sha256,
                                                                    options.index_sha256)))
        else:
            qualify_deployment(options.root, options.profile, options.image_id, options.output,
                               options.manifest_sha256)
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f"{options.command}: {error}\n")
