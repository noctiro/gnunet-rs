#!/usr/bin/env python3
"""Run the official C directory scanner with the installed Rust FS publish helper."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from build_api_probe import ApiProbe
from build_reference import sha256
from reference.layout import FS_LIBRARY, LIBEXEC, UTIL_LIBRARY
from daemon_compare.cases import comparison_case, comparison_main
from daemon_compare.fs_scan_contract import (
    DEPTH_CASE, DEPTH_DIRECTORY_COUNT, DEPTH_INPUT, DEPTH_WIRE, DEPTH_WIRE_LIMIT,
    HELPER, SCAN_CASES, TITLE, scan_arguments, scan_stdout, verify_depth_wire, verify_trace,
)
from daemon_compare.inputs import ReferenceBuild, snapshot_program
from daemon_compare.processes import Harness, artifact, private_environment


PROFILE = "fs_directory_scanner"
BUILDER = Path(__file__).resolve()
PROBE = ApiProbe(PROFILE, PROFILE, BUILDER.with_name("fs") / "directory_scanner.c",
                 BUILDER, (FS_LIBRARY, UTIL_LIBRARY))
TRACER = BUILDER.with_name("linux_exec_trace.py")


def fixtures(runtime):
    tree, empty = runtime / "tree", runtime / "empty"
    (tree / "nested").mkdir(parents=True)
    (tree / "empty").mkdir()
    empty.mkdir()
    html = runtime / "publication.html"
    for path in (tree / "top.txt", tree / "nested/one.txt", tree / "nested/two.txt"):
        path.write_bytes(b"fixture\n")
    (tree / "skipped").symlink_to("missing")
    html.write_text(f"<html><title>{TITLE}</title></html>", encoding="ascii")
    deep = leaf = runtime / DEPTH_INPUT
    for _ in range(DEPTH_DIRECTORY_COUNT):
        leaf /= "d"
    leaf.mkdir(parents=True)
    return {"single": html, "tree": tree, "empty": empty, "metadata": html, DEPTH_CASE: deep}


def closed_stdout(helper, path, env, output):
    # This is a separate pipe consumer. The C API abort owns helper termination
    # and does not isolate how the Rust process handles EPIPE.
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    stderr = output / "closed-stdout.stderr"
    command = [str(helper), str(path), "-"]
    with os.fdopen(write_fd, "wb") as writer, stderr.open("xb") as errors:
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=writer,
                                stderr=errors, timeout=10, check=False)
    return {"argv": command, "exit_code": result.returncode, "stderr": artifact(stderr, output)}


def observed_scan(harness, case, argv, helper, probe_digest, helper_digest, libraries, *, retain_images):
    output = harness.output / (case + "-images")
    mode = () if retain_images else ("--observe-only",)
    logs = harness.command_logs(case, [sys.executable, "-B", "-E", TRACER, *mode, "--output", output,
                                      "--helper", helper, "--", *argv])
    report = output / "processes.json"
    trace = json.loads(report.read_bytes())
    verify_trace(trace, case=case, caller_digest=probe_digest, helper_digest=helper_digest, libraries=libraries)
    if trace["caller"]["images"]["executed"]["argv"] != list(map(str, argv)) or trace["helper"]["program"] != str(helper):
        raise ValueError(f"{case}: scanner trace does not match the staged invocation")
    return logs, artifact(report, harness.output)


def compare(output, row, reference, c_probe, rust_helper, digests, *, observe_exec, retain_images):
    helper_digest = digests[rust_helper]
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gn-fs-scan-", dir=output) as scratch:
        runtime = Path(scratch)
        private = private_environment(runtime, empty_path=True)
        install = runtime / "install"
        libexec = install / LIBEXEC
        libexec.mkdir(parents=True)
        helper = snapshot_program(rust_helper, libexec, HELPER, expected=helper_digest)
        env = private | reference.environment | {"GNUNET_PREFIX": str(install)}
        row.update(installed_helper_sha256=helper_digest, extraction_provider="rust-native")
        libraries = {}
        if observe_exec:
            row["process_observations"] = {}
            libdir = Path(reference.receipt["prefix"]) / "lib"
            for _, stem in PROBE.libraries:
                staged = libdir / (stem + ".so")
                libraries[staged.resolve(strict=True)] = reference.digests[staged]
        inputs = fixtures(runtime)
        with Harness(output, env, report=row) as harness:
            for case in SCAN_CASES:
                expected = scan_stdout(case)
                command = [c_probe, case, *scan_arguments(case, inputs[case])]
                if observe_exec:
                    logs, trace = observed_scan(harness, case, command, helper, digests[c_probe],
                                                helper_digest, libraries, retain_images=retain_images)
                    row["process_observations"][case] = trace
                    harness.check(f"{case}-actor-images", True)
                else:
                    logs = harness.command_logs(case, command)
                with logs.stdout.open("rb") as stream:
                    harness.check(f"{case}-c-outcome", stream.read(len(expected) + 1) == expected)
            # C uses the same callback for a decoded ERROR and unexpected EOF.
            # Keep this helper wire run distinct from the observed C invocation.
            depth = inputs[DEPTH_CASE]
            wire = harness.command_logs(DEPTH_WIRE, [helper, depth, "-"], expected=2, env=private)
            with wire.stdout.open("rb") as stream:
                verify_depth_wire(stream.read(DEPTH_WIRE_LIMIT + 1), depth)
            harness.check(f"{DEPTH_WIRE}-frames", True)
            row["pipe_close"] = closed_stdout(helper, inputs["single"], private, output)
            harness.check("helper-closed-stdout", row["pipe_close"]["exit_code"] == 2)
            harness.check("installed-helper-unchanged", sha256(helper) == helper_digest)


def run(args, report):
    reference = ReferenceBuild.load(args.reference, PROFILE, expected_origin=args.expect_origin)
    helper = args.rust_helper.resolve(strict=True)
    probe = PROBE.build(reference, args.output / "c-probe")
    receipt = probe.with_name("build-result.json")
    report["c_probe_build"] = artifact(receipt, args.output)
    inputs = reference.bind(args.output, report, {"c_probe": probe, "rust_helper": helper})
    with comparison_case(report["directions"], "C-to-Rust") as row:
        compare(args.output / "C-to-Rust", row, reference, probe, helper, inputs.digests,
                observe_exec=args.observe_exec or args.capture_images, retain_images=args.capture_images)
    inputs.verify()
    if artifact(receipt, args.output) != report["c_probe_build"]:
        raise ValueError("FS directory scanner build receipt changed during comparison")


def add_options(parser):
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--observe-exec", action="store_true", help="verify the caller and helper images on Linux")
    mode.add_argument("--capture-images", action="store_true",
                      help="verify and retain copies of the Linux executable images for offline review")


if __name__ == "__main__":
    raise SystemExit(comparison_main(__doc__, PROFILE, run, actors=("rust-helper",),
                                     credential_hosts=None, add_options=add_options))
