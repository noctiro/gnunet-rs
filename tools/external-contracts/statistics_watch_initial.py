#!/usr/bin/env python3
"""Evaluate frozen artifacts for the STATISTICS WATCH initial-value case."""

from __future__ import annotations

import argparse
import configparser
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path


ADAPTER = "statistics-watch-initial-linux"
BUILD_KIND = "statistics-watch-native-rust-build"
BUILD_SCHEMA = 2
GIT_TAG = "v0.29.1"
GIT_BUILD = "unmodified-official-c-reference-build"
PUBLISHED_BUILD = "unmodified-signed-gnu-c-reference-build"
REVISION = "346358e26d4dcc2dc4f51bef5d52dca29c7d8165"
SUBSYSTEM, COUNTER, VALUE = "rust-c-interop", "counter", 55
TEXT_BOUND = 16 * 1024 * 1024


@dataclass(frozen=True)
class WatchProfile:
    case: str
    profile: str
    direction: str
    roles: tuple[str, str]
    participants: tuple[str, str]
    package: str
    program: str
    source: str
    feature: str | None = None

    @property
    def rust_actor(self):
        return self.participants[1] if self.direction == "Rust-to-C" else self.participants[0]

    @property
    def c_artifact(self):
        return "service" if self.direction == "Rust-to-C" else "client"


FORWARD = WatchProfile(
    "statistics.watch-initial:case:1", "statistics-private-unix-watch-initial", "C-to-Rust",
    ("rust-service-watch-initial", "c-watch-initial"), ("rust_service", "c_client"),
    "gnunet-service-statistics", "gnunet-service-statistics", "src/main.rs",
)
REVERSE = WatchProfile(
    "statistics.watch-initial:case:2", "statistics-private-unix-watch-initial-from-c", "Rust-to-C",
    ("c-service-watch-initial", "rust-watch-initial"), ("c_service", "rust_statistics"),
    "gnunet-cli", "gnunet-statistics", "src/bin/gnunet-statistics.rs", "statistics",
)
PROFILES = {profile.direction: profile for profile in (FORWARD, REVERSE)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bounded(path):
    with path.open("rb") as stream:
        data = stream.read(TEXT_BOUND + 1)
    require(len(data) <= TEXT_BOUND, "oversized evidence artifact")
    return data


def compiler_host(data):
    fields = dict(line.split(": ", 1) for line in data.decode("utf-8").splitlines() if ": " in line)
    host = fields.get("host", "")
    require("-linux-" in host and fields.get("release") and fields.get("commit-hash"),
            "the Rust compiler must report an installed Linux host toolchain")
    return host


def native_actor_argv(package, program, target_dir, *, feature=None):
    # Stay in Cargo's native mode so the daemon comparisons can reuse compiled dependencies.
    argv = ["cargo", "build", "--locked", "--offline", "--jobs", "1", "--package", package,
            "--bin", program, "--target-dir", str(target_dir), "--message-format=json"]
    if feature is not None:
        argv.extend(("--no-default-features", "--features", feature))
    return argv


def native_actor_path(target_dir, program):
    return target_dir / "debug" / program


class Artifacts:
    def __init__(self, root, receipt):
        self.root = root.resolve()
        self.by_path = {ref["path"]: ref["sha256"] for ref in receipt["artifacts"]}
        self.run = Path(receipt["observation"]["path"]).parent

    def read(self, ref):
        value = Path(ref["path"])
        require(not value.is_absolute() and ".." not in value.parts and value.as_posix() == ref["path"],
                "unsafe evidence artifact path")
        path = self.root
        for component in value.parts:
            path = path / component
            require(not path.is_symlink(), "aliased evidence artifact")
        require(path.is_file(), "missing evidence artifact")
        raw = bounded(path)
        require(sha(raw) == ref["sha256"], "wrong evidence artifact hash")
        return raw

    def run_ref(self, reference):
        path = (self.run / reference["path"]).as_posix()
        require(not Path(reference["path"]).is_absolute(), "run artifact must be relative")
        return {"path": path, "sha256": reference["sha256"]}

    def observed(self, ref):
        declared = self.run_ref(ref)
        require(self.by_path.get(declared["path"]) == declared["sha256"],
                "run artifact missing from receipt")
        return self.read(declared)


def build_input(build, original):
    path = Path(original["path"])
    require(path.is_absolute(), "build input needs its original path")
    matches = [ref for ref in build["inputs"] if ref["sha256"] == original["sha256"]
               and path.parts[-len(Path(ref["path"]).parts):] == Path(ref["path"]).parts]
    require(len(matches) == 1, "recorded build input is absent or repeated in the evidence bundle")
    return matches[0]


def check_reference(artifacts, receipt, run, c):
    upstream = run["upstream"]
    require(c["status"] == "passed" and c["host"]["system"] == "Linux"
            and c["source_unchanged"] is True and c["upstream"] == upstream
            and c["kind"] == run["reference_build_kind"], "wrong reference C build")
    if receipt["schema"] == 1:
        require(c["kind"] == GIT_BUILD and "published_inputs" not in c
                and upstream["revision"] == REVISION and upstream["tag"] == GIT_TAG
                and upstream["tracked_sources_clean"] is True, "wrong pinned Git C build")
        return GIT_TAG.removeprefix("v")

    reference = receipt["published_reference"]
    require(c["kind"] == PUBLISHED_BUILD and upstream == reference["source"]
            and upstream["kind"] == "signed-gnu-release"
            and c["published_verifier_sha256"] == receipt["implementation_inputs"].get("tools/reference/published_source.py"),
            "wrong signed package C build")
    version = upstream["version"]
    publication = Path(c["build"]).parent
    package = "gnunet-" + version
    require(publication.is_absolute() and Path(c["source"]) == publication / "source" / package,
            "C build did not use the staged package tree")
    require(any(row["name"] == "meson-setup" and type(row["exit_code"]) is int and row["exit_code"] == 0
                and row["argv"][1:4] == ["setup", c["build"], c["source"]] for row in c["commands"]),
            "missing successful C configuration of the staged package tree")
    files = reference["files"]
    for name, filename in (("archive", package + ".tar.gz"), ("signature", package + ".tar.gz.sig"),
                           ("signing_key", "release-key.asc"), ("verification", "signature.log")):
        original, retained = c["published_inputs"][name], files[name]
        path = Path(original["path"])
        suffix = Path(retained["path"]).parts
        require(path == publication / "publication" / filename and path.parts[-len(suffix):] == suffix
                and original["sha256"] == retained["sha256"], "signed package input differs from the C build: " + name)
    log = artifacts.read(files["verification"])
    signatures = [line.split() for line in log.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG ")]
    require(len(signatures) == 1 and len(signatures[0]) == 12
            and signatures[0][-1] == upstream["signer_fingerprint"].encode("ascii"),
            "missing archive signature verification by the reviewed signer")
    return version


def check_build(artifacts, receipt, run, participants, profile):
    c = decode(artifacts.observed(run["retained_reference_receipt"]))
    version = check_reference(artifacts, receipt, run, c)
    c_actor = participants["c_" + profile.c_artifact]
    c_binary = c["artifacts"][profile.c_artifact]
    require(c_binary["sha256"] == c_actor["sha256"] and c_binary["path"] == c_actor["original"],
            "official C actor is absent from the reference build")
    c_target = {"client": "gnunet-statistics", "service": "gnunet-service-statistics"}[profile.c_artifact]
    require(any(row["name"] == "meson-build" and type(row["exit_code"]) is int and row["exit_code"] == 0
                and c_target in row["argv"] for row in c["commands"]),
            "missing successful official C build command")
    generated = artifacts.read(build_input(receipt["build"], c["generated_config"]))
    definitions = [line for line in generated.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
    require(definitions == [f'#define PACKAGE_VERSION "{version}"'.encode()],
            "generated C configuration has the wrong reference version")
    inputs = receipt["implementation_inputs"]
    for key, path in (("builder_sha256", "tools/reference/build_reference.py"),
                      ("reference_policy_sha256", "spec/gnunet/compatibility-policy.json")):
        require(c[key] == inputs.get(path), "official C build did not bind its current builder and policy")

    build = receipt["build"]
    rust = decode(artifacts.read(build["receipt"]))
    rust_actor = participants[profile.rust_actor]
    require(rust["kind"] == BUILD_KIND and type(rust["schema"]) is int and rust["schema"] == BUILD_SCHEMA
            and type(rust["exit_code"]) is int and rust["exit_code"] == 0
            and rust["host"] == c["host"] == build["toolchain"]["host"]
            and rust["source_inputs"] == inputs and rust["argv"] == build["argv"]
            and rust["binary"] == {"path": rust_actor["original"], "sha256": rust_actor["sha256"]},
            "Rust build record does not match the reviewed inputs and actor")
    lock = Path(rust["lockfile"]["path"])
    require(lock.is_absolute() and lock.name == "Cargo.lock"
            and rust["lockfile"]["sha256"] == inputs.get("Cargo.lock"),
            "Rust build did not bind its workspace lockfile")
    compiler = build_input(build, rust["compiler"])
    require(compiler == build["toolchain"]["rustc"], "wrong recorded Rust compiler")
    compiler_host(artifacts.read(compiler))
    cargo_log = build_input(build, rust["cargo_log"])
    target_dir = Path(rust["cargo_log"]["path"]).parent.parent / "target"
    require(build["argv"] == native_actor_argv(profile.package, profile.program, target_dir, feature=profile.feature)
            and rust_actor["original"] == str(native_actor_path(target_dir, profile.program)),
            "wrong Rust build command")
    events = [decode(line) for line in artifacts.read(cargo_log).splitlines()]
    require(events and events[-1].get("reason") == "build-finished" and events[-1].get("success") is True,
            "missing Cargo build completion")
    compiled = [event for event in events if event.get("reason") == "compiler-artifact"]
    workspace = lock.parent
    for event in compiled:
        for name in (event["manifest_path"], event["target"]["src_path"]):
            path = Path(name)
            if path.is_relative_to(workspace):
                require(path.relative_to(workspace).as_posix() in inputs,
                        "Cargo compiled workspace inputs outside the reviewed profile")
    outputs = [event for event in compiled if event.get("executable") == rust_actor["original"]]
    require(len(outputs) == 1, "Rust actor executable is absent or repeated in Cargo build output")
    target = outputs[0]["target"]
    package = workspace / "apps" / profile.package
    require(outputs[0]["fresh"] is False and outputs[0].get("profile", {}).get("test") is False
            and target["name"] == profile.program and target["kind"] == ["bin"]
            and Path(target["src_path"]) == package / profile.source
            and Path(outputs[0]["manifest_path"]) == package / "Cargo.toml",
            "wrong Rust actor build target")
    return c


def check_actor(artifacts, row, process, participant):
    require(row["argv"] == process["argv"] and row["argv"][0] == participant["snapshot"]
            and row["configuration"] and row.get("owned_process_group") is True
            and row["one_shot"] is False and row["diagnostic"] is False
            and type(row["exit_code"]) is int and row["exit_code"] == 0
            and not any(row.get(flag) for flag in ("forced_kill", "forced_cleanup", "timed_out", "launch_failure")),
            "owned actor did not complete normally")
    epoch = row["ready_images"]
    require(epoch == row["pre_stop_images"], "actor executable mappings changed")
    binary = artifacts.run_ref(epoch["binary"])
    loaded = {artifacts.run_ref({"path": path, "sha256": value})["path"]: value
              for path, value in epoch["loaded_files"].items()}
    require(binary == process["binary"] and binary["sha256"] == participant["sha256"]
            and process["binary_before"] == process["binary_after"] == binary["sha256"]
            and loaded == process["loaded_files_before"] == process["loaded_files_after"],
            "receipt does not match live actor images")
    files = epoch["mapped_files"]
    identities = {(tuple(row["device"]), row["inode"]) for row in files}
    require(files and files[0]["artifact"] == epoch["binary"]
            and files[0]["mapped_path"] == participant["snapshot"] and len(identities) == len(files)
            and all(len(device) == 2 and all(type(number) is int and number >= 0 for number in device)
                    and type(inode) is int and inode > 0 for device, inode in identities)
            and {row["artifact"]["path"]: row["artifact"]["sha256"] for row in files[1:]} == epoch["loaded_files"],
            "incomplete actor map identities")
    return tuple(artifacts.observed({"path": row[name], "sha256": row[name + "_sha256"]})
                 for name in ("stdout", "stderr")), files


def verify(root, receipt):
    profile = PROFILES.get(receipt["direction"])
    require(profile is not None, "unknown WATCH direction")
    require((receipt["requirement"], receipt["profile"], receipt["direction"], receipt["adapter"])
            == (profile.case, profile.profile, profile.direction, ADAPTER)
            and ((receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION)
                 or (receipt["schema"] == 2 and "published_reference" in receipt)),
            "wrong WATCH case, topology, direction or reference")
    artifacts = Artifacts(root, receipt)
    run = decode(artifacts.read(receipt["observation"]))
    require(run["kind"] == "official-c-statistics-daemon-ipc" and run["schema"] == 1
            and run["selected_profile"] == "watch-initial-only" and run["status"] == "passed"
            and run["watch_direction"] == profile.direction
            and run["full_c_statistics_daemon"] is (profile == REVERSE)
            and run["cleanup_errors"] == [] and run["owned_processes_reaped"] is True
            and run["owned_runtime_removed"] is True and run["diagnostics"]["commands"] == [],
            "wrong or unclean WATCH run")
    fingerprints = run["input_fingerprints"]
    files = fingerprints["source_files"] + fingerprints["spec_files"]
    inputs = {row["path"]: row["sha256"] for row in files}
    require(len(inputs) == len(files) and receipt["implementation_inputs"]
            and all(inputs.get(path) == digest for path, digest in receipt["implementation_inputs"].items()),
            "WATCH runtime is stale or lacks source bindings")
    require(all(run.get(key) is True for key in ("source_unchanged", "reference_unchanged",
                "reference_receipt_unchanged", "reference_runtime_inputs_unchanged",
                "configurations_unchanged", "participants_unchanged", "persistent_dumps_unchanged")),
            "WATCH runtime inputs changed")
    commands, processes, participants = run["commands"], receipt["processes"], run["participants"]
    require(tuple(row["name"] for row in commands) == profile.roles and set(participants) == set(profile.participants)
            and len(processes) == 2 and {row["role"] for row in processes} == set(profile.roles)
            and all(type(row["pid"]) is int and row["pid"] > 0 for row in commands)
            and commands[0]["pid"] != commands[1]["pid"], "wrong process set")
    by_role = {row["role"]: row for row in processes}
    coverage = run["linux_image_capture"]
    require(coverage["status"] == "matched-long-lived-actors"
            and coverage["matched_long_lived"] == [row["stdout"] for row in commands]
            and not any(coverage[key] for key in ("unobserved_one_shot", "excluded_diagnostic", "failures")),
            "incomplete live image coverage")
    c_build = check_build(artifacts, receipt, run, participants, profile)

    service, watcher = commands
    runtime = Path(run["owned_runtime"])
    require(runtime.is_absolute() and ".." not in runtime.parts,
            "invalid private runtime path")
    config_name = str(runtime / "watch.conf")
    common = ["-c", config_name, "-L", "ERROR"]
    require(service["argv"][1:] == common
            and watcher["argv"][1:] == common + ["-q", "-s", SUBSYSTEM, "-n", COUNTER, "-w"],
            "incorrect service or WATCH arguments")
    configuration = service["configuration"]
    require(configuration == watcher["configuration"] and run["configurations"] == {config_name: configuration},
            "actors did not use the same retained configuration")
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(artifacts.observed(configuration).decode("utf-8"))
    settings = config["statistics"]
    require(settings["unixpath"] == str(runtime / "watch.sock")
            and settings["database"] == str(runtime / "watch.dat") and settings["port"] == "0"
            and settings["hostname"] == "localhost" and settings["unix_match_uid"] == "YES"
            and settings["start_on_demand"] == "NO" and settings["disable_socket_forwarding"] == "YES",
            "WATCH configuration is not the selected private Unix profile")
    (fixture,) = run["persistent_dumps"]
    names = SUBSYSTEM.encode() + b"\0" + COUNTER.encode() + b"\0"
    require(artifacts.observed(fixture) == ((16 + len(names)).to_bytes(2, "big") + b"\x00\xa8"
            + (2).to_bytes(4, "big") + VALUE.to_bytes(8, "big") + names),
            "invalid preloaded public SET fixture")

    (service_out, _), service_maps = check_actor(artifacts, service, by_role[profile.roles[0]],
                                                participants[profile.participants[0]])
    (watch_out, _), watch_maps = check_actor(artifacts, watcher, by_role[profile.roles[1]],
                                           participants[profile.participants[1]])
    maps, libraries = ((watch_maps, ("libgnunetutil", "libgnunetstatistics")) if profile == FORWARD
                       else (service_maps, ("libgnunetutil",)))
    for library in libraries:
        official = {row["sha256"] for row in c_build["libraries"] if Path(row["path"]).name.startswith(library + ".")}
        require(any(Path(row["mapped_path"]).name.startswith(library + ".")
                    and row["artifact"]["sha256"] in official for row in maps[1:]),
                "official C library not seen in the actor: " + library)
    if profile == FORWARD:
        require(b"READY statistics persistence=official-set-snapshot" in service_out.splitlines(),
                "missing Rust service readiness record")
    require(watch_out.splitlines() == [str(VALUE).encode()],
            "expected one WATCH value from the selected service")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    raw = bounded(args.receipt)
    verify(args.evidence_root, decode(raw))
    print(json.dumps({"receipt_sha256": sha(raw), "semantic_verdict": "pass"}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, configparser.Error) as error:
        raise SystemExit(f"STATISTICS WATCH evidence rejected: {error}")
