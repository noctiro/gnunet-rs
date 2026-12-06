"""Original Linux DHT comparison build and image provenance."""

from dataclasses import dataclass
from pathlib import Path
import re
import shlex

from reference.daemon_compare.dht_contract import CacheMode, RUST_TARGETS
from reference.layout import CONFIG_HEADER, LIBEXEC, UTIL_LIBRARY
from resolver_forward_hosts import absolute, check_images, successful
from statistics_watch_initial import (
    PUBLISHED_BUILD, REVISION, build_input, check_reference, compiler_host, decode, require,
)


# All qualified DHT modes use the same normal Rust binaries.
BUILD_KIND = "local-dht-sqlite-temporary-rust-build"
DIRECTIONS = ("C-to-Rust", "Rust-to-C")
CHECKPOINTS = ("ready_images", "pre_stop_images")
HEAP_PLUGIN = "libgnunet_plugin_datacache_heap.so"
SQLITE_PLUGIN = "libgnunet_plugin_datacache_sqlite.so"
BASE_LIBRARIES = (UTIL_LIBRARY, ("src/service/statistics", "libgnunetstatistics"))
DHT_LIBRARIES = (
    ("src/lib/block", "libgnunetblock"),
    ("src/lib/block", "libgnunetblockgroup"),
    ("src/lib/hello", "libgnunethello"),
    ("src/lib/sq", "libgnunetsq"),
    ("src/service/core", "libgnunetcore"),
    ("src/service/datacache", "libgnunetdatacache"),
    ("src/service/dht", "libgnunetdht"),
    ("src/service/nse", "libgnunetnse"),
    ("src/service/peerstore", "libgnunetpeerstore"),
    ("src/service/pils", "libgnunetpils"),
    ("src/service/transport", "libgnunettransportapplication"),
)
DHT_PLUGINS = {
    HEAP_PLUGIN: "src/plugin/datacache",
    SQLITE_PLUGIN: "src/plugin/datacache",
    "libgnunet_plugin_block_test.so": "src/plugin/block",
    "libgnunet_plugin_block_dht.so": "src/plugin/dht",
}
C_TARGETS = {
    "c_client": ("dht", "client", "src/cli/dht/gnunet-dht-get", "bin"),
    "c_put": ("dht", "put", "src/cli/dht/gnunet-dht-put", "bin"),
    "c_monitor": ("dht", "monitor", "src/cli/dht/gnunet-dht-monitor", "bin"),
    "c_hello": ("dht", "hello", "src/cli/dht/gnunet-dht-hello", "bin"),
    "c_service": ("dht", "service", "src/service/dht/gnunet-service-dht", LIBEXEC),
    "c_pils": ("dht", "pils", "src/service/pils/gnunet-service-pils", LIBEXEC),
    "c_statistics": (None, "service", "src/service/statistics/gnunet-service-statistics", LIBEXEC),
}
UNCLEAN = ("launch_failure", "interrupted", "forced_kill", "forced_cleanup", "deferred_signals",
           "inherited_fds", "stdin")
SHA256 = re.compile(r"[0-9a-f]{64}")


def reference_record(report):
    return {"path": "reference-build.json", "sha256": report["reference_receipt_sha256"]}


def run_case(report, case):
    participants, cases = report["participants"], report["cases"]
    network = report["network"]
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["kind"] == "official-c-dht" and report["reference_profile"] == "dht"
            and "failure" not in report and "blockers" not in report
            and participants.keys() == C_TARGETS.keys() | RUST_TARGETS.keys()
            and all(ref.keys() == {"path", "sha256"} and absolute(ref["path"])
                    and SHA256.fullmatch(ref["sha256"]) for ref in participants.values())
            and len({ref["path"] for ref in participants.values()}) == len(participants)
            and len({ref["sha256"] for ref in participants.values()}) == len(participants)
            and report["rust_build"].keys() == RUST_TARGETS.keys()
            and re.fullmatch(r"[0-9a-f]{40}", report["source_revision"])
            and network.keys() == {"parent_netns", "netns"}
            and all(type(inode) is int and inode > 0 for inode in network.values())
            and network["parent_netns"] != network["netns"], "invalid original private DHT comparison result")
    statuses = {row["status"] for row in cases.values()}
    row = cases[case]
    require(statuses <= {"passed", "failed"}
            and report["status"] == ("failed" if "failed" in statuses else "passed")
            and row["status"] == "passed" and "failure" not in row,
            "missing passed private DHT comparison case: " + case)
    return row


def require_reference_origin(receipt):
    require(type(receipt["schema"]) is int
            and (receipt["schema"] == 1 and receipt.get("reference_revision") == REVISION
                 or receipt["schema"] == 2 and "published_reference" in receipt), "wrong DHT reference origin")


def case_ref(case, ref):
    name = ref["path"]
    require(Path(name).name == name and name not in ("", ".", ".."), "invalid DHT case artifact name")
    return {"path": f"{case}/{name}", "sha256": ref["sha256"]}


def log_ref(case, command, index, channel):
    name = f"{index:02d}-{command['name']}.{channel}"
    require(command[channel] == name, "uncorrelated original DHT command log")
    return case_ref(case, {"path": name, "sha256": command[channel + "_sha256"]})


def stage_c_libraries(reference):
    build, prefix = (absolute(reference[key]) for key in ("build", "prefix"))
    dht = reference["dht"]
    refs = {}
    for records, families in ((reference["libraries"], BASE_LIBRARIES), (dht["libraries"], DHT_LIBRARIES)):
        locations = {stem: directory for directory, stem in families}
        digests = {stem: set() for stem in locations}
        links, seen = [], set()
        for row in records:
            path = absolute(row["path"])
            stem, suffix, version = path.name.partition(".so")
            require(path.parent == prefix / "lib" and stem in locations and suffix
                    and (not version or re.fullmatch(r"(?:\.\d+)+", version))
                    and type(row["symlink"]) is bool and SHA256.fullmatch(row["sha256"])
                    and path not in seen, "wrong staged DHT library identity")
            seen.add(path)
            if row["symlink"]:
                links.append((stem, row["sha256"]))
            else:
                refs[str(path)] = {"path": str(build / locations[stem] / path.name), "sha256": row["sha256"]}
                digests[stem].add(row["sha256"])
        require(all(digests.values()) and all(digest in digests[stem] for stem, digest in links),
                "missing original DHT reference library or unmatched symlink")
    plugins = dht["plugins"]
    require(len(plugins) == len(DHT_PLUGINS)
            and {absolute(row["path"]).name for row in plugins} == DHT_PLUGINS.keys(),
            "wrong staged DHT plugins")
    for row in plugins:
        path = absolute(row["path"])
        require(path.parent == prefix / "lib" / "gnunet" and row["symlink"] is False
                and SHA256.fullmatch(row["sha256"]), "wrong staged DHT plugin identity")
        refs[str(path)] = {"path": str(build / DHT_PLUGINS[path.name] / path.name), "sha256": row["sha256"]}
    return refs


def official_images(images, staged, actor, cache):
    official = {}
    digests = {ref["sha256"] for ref in staged.values()}
    for mapped in images["mapped_files"][1:]:
        path, digest = mapped["mapped_path"], mapped["artifact"]["sha256"]
        if Path(path).name.startswith("libgnunet") or digest in digests:
            require(actor in C_TARGETS and path not in official
                    and path in staged and staged[path]["sha256"] == digest,
                    "DHT actor used an unbound C image: " + actor)
            official[path] = staged[path]
    if actor.startswith("c_"):
        names = {Path(path).name for path in official}
        expected = {HEAP_PLUGIN if cache is CacheMode.HEAP else SQLITE_PLUGIN} if actor == "c_service" else set()
        require({name.split(".so", 1)[0] for name in names} >= {UTIL_LIBRARY[1]}
                and names & {HEAP_PLUGIN, SQLITE_PLUGIN} == expected,
                "wrong original DHT C library or cache plugin: " + cache.value)
    return official


def daemon_record(artifacts, command, participant, role):
    ready, pre_stop = (command[phase] for phase in CHECKPOINTS)
    argv = command["argv"]
    require(ready == pre_stop and ready["argv"] == argv, "DHT service image or argv changed: " + role)
    binary, dependencies = check_images(artifacts, ready, participant)
    return {"role": role, "argv": argv, "binary": binary, "binary_before": binary["sha256"],
            "binary_after": binary["sha256"], "loaded_files_before": dependencies,
            "loaded_files_after": dependencies, "exit_code": 0, "termination": "exited"}


@dataclass(frozen=True)
class BuildProjection:
    inputs: tuple[dict, ...]
    binaries: tuple[dict, ...]
    compiler: dict
    argv: list[str]
    host: dict
    generated: dict
    version: str
    processes: list[dict]


def command_inputs(rows, names, directory):
    require(tuple(row["name"] for row in rows) == names, "wrong DHT reference build commands")
    refs = []
    for row in rows:
        require(successful(row) and absolute(row["log"]) == directory / (row["name"] + ".log"),
                "failed or unrelated DHT reference build command")
        refs.append({"path": row["log"], "sha256": row["log_sha256"]})
    return refs


def reference_build(artifacts, receipt, report, reference):
    version = check_reference(artifacts, receipt, report, reference)
    inputs = receipt["implementation_inputs"]
    build, prefix, source = (absolute(reference[key]) for key in ("build", "prefix", "source"))
    commands, tools = reference["commands"], reference["tool_versions"]
    refs = command_inputs(commands, ("meson-setup", "meson-build"), build.parent)
    refs += command_inputs(tools, ("meson-version", "compiler-version"), build.parent)
    setup, compile = (row["argv"] for row in commands)
    targets = ({Path(expected).name for _, _, expected, _ in C_TARGETS.values()}
               | {name.removeprefix("lib").removesuffix(".so") for name in DHT_PLUGINS})
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["builder_sha256"] == inputs["tools/reference/build_reference.py"]
            and reference["reference_policy_sha256"] == inputs["spec/gnunet/compatibility-policy.json"]
            and setup[1:5] == ["setup", str(build), str(source), "--prefix=" + str(prefix)]
            and (reference["kind"] != PUBLISHED_BUILD or "--wrap-mode=nodownload" in setup[5:])
            and compile[:5] == [setup[0], "compile", "-C", str(build), "-j"]
            and re.fullmatch(r"[1-9][0-9]*", compile[5]) and targets <= set(compile[6:])
            and tools[0]["argv"] == [setup[0], "--version"]
            and tools[1]["argv"] == [*shlex.split(reference["build_environment"].get("CC", "cc")), "--version"],
            "wrong original DHT reference build or targets")
    library_path = str(prefix / "lib")
    require(reference["runtime_environment"] == {"GNUNET_PREFIX": str(prefix), "LD_LIBRARY_PATH": library_path,
                                                 "DYLD_LIBRARY_PATH": library_path}, "wrong reference DHT prefix")
    generated = reference["generated_config"]
    configs = reference["dht"]["generated_configurations"]
    config_paths = ("src/service/dht/dht.conf", "src/service/dht/dhtu.conf", "src/service/pils/pils.conf",
                    "src/service/datacache/datacache.conf")
    require(absolute(generated["path"]) == build / CONFIG_HEADER
            and [absolute(ref["path"]) for ref in configs] == [build / path for path in config_paths],
            "wrong generated DHT reference configuration")
    originals = {}
    for actor, (group, name, target, directory) in C_TARGETS.items():
        binary = (reference[group] if group else reference)["artifacts"][name]
        staged = report["participants"][actor]
        require(staged == {"path": binary["path"], "sha256": binary["sha256"]}
                and absolute(staged["path"]) == prefix / directory / Path(target).name
                and absolute(binary["built_path"]) == build / target, "wrong staged DHT actor: " + actor)
        originals[actor] = {"path": binary["built_path"], "sha256": binary["sha256"]}
    return [*refs, generated, *configs], originals, generated, version


def check_cargo(raw, actor, target, workspace, inputs):
    kind, name, manifest = target
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    require(rows and [row for row in rows if row["reason"] == "build-finished"] == [rows[-1]]
            and rows[-1].get("success") is True, "missing successful terminal DHT Cargo build")
    compiled = [row for row in rows if row["reason"] == "compiler-artifact"]
    for row in compiled:
        for value in (row["manifest_path"], row["target"]["src_path"]):
            path = absolute(value)
            if path.is_relative_to(workspace):
                require(str(path.relative_to(workspace)) in inputs, "unbound local DHT Cargo input: " + str(path))
    outputs = [row for row in compiled if row["target"]["kind"] in (["bin"], ["example"])]
    require(len(outputs) == 1, "DHT Cargo build did not isolate one executable target")
    row, = outputs
    source = {"gnunet-dht-put": "put.rs", "gnunet-dht-monitor": "monitor.rs"}.get(name, "main.rs")
    require(row["executable"] == actor["path"] and row["profile"]["test"] is False
            and row["manifest_path"] == str(workspace / manifest)
            and row["target"]["src_path"] == str((workspace / manifest).parent / "src" / source)
            and row["target"]["kind"] == [kind] and row["target"]["name"] == name, "wrong native DHT Cargo output")


def rust_build_inputs(artifacts, receipt, report, reference, rust):
    inputs = receipt["implementation_inputs"]
    require(type(rust["schema"]) is int and rust["schema"] == 1 and rust["kind"] == BUILD_KIND
            and successful(rust) and rust["source_inputs"] == inputs
            and rust["source_revision"] == report["source_revision"]
            and rust["host"] == reference["host"] and rust["host"]["system"] == "Linux"
            and rust["actors"].keys() == RUST_TARGETS.keys(),
            "wrong native DHT Rust build provenance")
    workspace = absolute(rust["lockfile"]["path"]).parent
    compiler = absolute(rust["compiler"]["path"])
    require(compiler.name == "rustc-info.txt" and rust["lockfile"] == {
        "path": str(workspace / "Cargo.lock"), "sha256": inputs["Cargo.lock"]}, "wrong DHT compiler or lockfile")
    refs = [rust["compiler"]]
    for actor, target in RUST_TARGETS.items():
        kind, name, _ = target
        record = rust["actors"][actor]
        directory = absolute(record["argv"][5])
        package = "gnunet-dht-command" if actor in ("rust_put", "rust_monitor") else name
        participant = report["participants"][actor]
        require(record["argv"] == ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                                   "--target-dir", str(directory), "-p", package, "--" + kind, name]
                and participant == record["binary"] and absolute(participant["path"]) == directory / "debug" / name,
                "wrong native DHT artifact or build command: " + actor)
        log, retained = record["cargo_log"], report["rust_build"][actor]
        require(absolute(log["path"]) == compiler.parent.parent / ("bin-" + name + ".jsonl")
                and retained == {"path": name + ".cargo.jsonl", "sha256": log["sha256"]},
                "different original and retained DHT Cargo log: " + actor)
        check_cargo(artifacts.observed(retained), participant, target, workspace, inputs)
        refs.append(log)
    return refs


def validate_build(artifacts, receipt, expected, profile):
    build = receipt["build"]
    refs = [build_input(build, ref) for ref in expected.inputs]
    compiler = build_input(build, expected.compiler)
    require(build["profile"] == profile and build["argv"] == expected.argv
            and build["toolchain"] == {"host": expected.host, "rustc": compiler}
            and compiler_host(artifacts.read(compiler)).split("-", 1)[0] == expected.host["machine"]
            and len(build["inputs"]) == len(refs)
            and {ref["path"]: ref["sha256"] for ref in build["inputs"]} == {ref["path"]: ref["sha256"] for ref in refs}
            and len(build["binaries"]) == len(expected.binaries), "wrong frozen DHT build provenance")
    for binary in expected.binaries:
        build_input({"inputs": build["binaries"]}, binary)
    header = artifacts.read(build_input(build, expected.generated))
    require([line for line in header.splitlines() if line.startswith(b"#define PACKAGE_VERSION ")]
            == [f'#define PACKAGE_VERSION "{expected.version}"'.encode()], "wrong generated C DHT version")
