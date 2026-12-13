"""Run and summarize one performance suite selected by the CI planner."""

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys

from commands import CI, COMPARE, run
from matrix import RESOLVER_REPORTS, WORKLOADS
from peer_cases import selected_cases
from summary import collect, render_comparisons


def build_actor(app, receipt, *options):
    return run(COMPARE / "build_actor.py", "--app", app, "--output", receipt, *options)


def resolver(args, reference):
    actor = args.output / "build/resolver.json"
    if not build_actor("gnunet-service-resolver", actor):
        return False
    passed = True
    for profile in RESOLVER_REPORTS:
        passed &= run(COMPARE / "run.py", *reference, "--profile", profile,
                      "--operations", "2000", "--timeout", "90", "--rust-service-build", actor,
                      "--output", args.output / profile, network="resolver", system_python=True)
    return passed


def run_timed_profiles(args, reference, script, build_dir, timed_profile, *, build_options=(), network=None):
    actors = args.output / "build" / build_dir
    if not run(script, "build-actors", "--output", actors, "--jobs", args.jobs, *build_options):
        return False
    passed = True
    for profile in args.job["reports"].split():
        options = ()
        if profile == timed_profile:
            if not args.hyperfine:
                print(f"{profile} requires Hyperfine", file=sys.stderr)
                passed = False
                continue
            options = ("--hyperfine", args.hyperfine)
        passed &= run(script, *reference, "--rust-build-dir", actors, "--profile", profile,
                      "--output", args.output / profile, *options, network=network, system_python=network is not None)
    return passed


def run_job(args):
    reference = ("--reference", args.reference)
    output = ("--output", args.output)
    workload = ("--workload", args.workload)
    hyperfine = ("--hyperfine", args.hyperfine) if args.hyperfine else ()
    valgrind = ("--valgrind", args.valgrind) if args.valgrind else ()
    job = args.job
    match job["suite"]:
        case "cli":
            if not hyperfine:
                print("Standalone command comparisons require Hyperfine", file=sys.stderr)
                return False
            return run(CI / "cli_cases.py", *workload, *reference, *output, *hyperfine)
        case "ipc":
            options = ("--native", "--require-cli") if job["native"] else ()
            if job.get("nat"):
                options += ("--nat",)
            if options or valgrind:
                passed = run(CI / "local_ipc.py", *reference, *output, *options, *hyperfine, *valgrind)
            else:
                print("IPC allocation comparisons require Valgrind", file=sys.stderr)
                passed = False
            if job.get("resolver"):
                passed &= resolver(args, reference)
            return passed
        case "fs":
            options = ("--heap",) if job["heap"] else ()
            return run(CI / "fs_cases.py", *workload, *reference, *output, *options, *hyperfine, *valgrind)
        case "arm":
            return run_timed_profiles(args, reference, COMPARE / "arm_lifecycle.py", "arm", "arm-lifecycle")
        case "gns":
            options = ("--with-cli",) if hyperfine else ()
            return run_timed_profiles(args, reference, COMPARE / "gns_local.py", "gns", "gns-local",
                                      build_options=options, network="gns_local")
        case "dht":
            dht, pils = (args.output / "build" / f"{name}.json" for name in ("dht", "pils"))
            return (build_actor("gnunet-service-dht", dht, "--no-default-features", "--features", "sqlite")
                    and build_actor("gnunet-service-pils", pils)
                    and run(CI / "dht_cases.py", *workload, *reference, *output, "--rust-service-build", dht,
                            "--rust-pils-build", pils, system_python=True))
        case "peers":
            node, hello = (args.output / "build" / f"peer-{name}.json" for name in ("node", "hello"))
            return (build_actor("gnunet-node", node) and build_actor("gnunet-hello", hello)
                    and run(CI / "peer_cases.py", *workload, *reference, *output, "--rust-node-build", node,
                            "--rust-hello-build", hello, *valgrind, system_python=True))
        case suite:
            raise ValueError(f"unsupported performance suite: {suite}")


def record_host(output):
    probes = {
        "Linux": (("lscpu",),),
        "Darwin": (("sw_vers",), ("sysctl", "hw.model", "hw.logicalcpu", "hw.physicalcpu", "hw.memsize")),
        "FreeBSD": (("freebsd-version", "-kru"), ("sysctl", "hw.model", "hw.ncpu", "hw.physmem")),
    }
    with (output / "host.txt").open("wb") as log:
        for command in (("uname", "-a"), *probes.get(platform.system(), ())):
            log.write(f"$ {shlex.join(command)}\n".encode())
            log.flush()
            try:
                subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=False,
                               env={**os.environ, "LC_ALL": "C"})
            except OSError as error:
                log.write(f"{error}\n".encode())


def run_and_summarize(args):
    args.output.mkdir(parents=True, exist_ok=True)
    summary_path = args.output / "summary.md"
    summary_path.unlink(missing_ok=True)
    reports = args.job["reports"].split()
    peer_plan = None
    if args.job["suite"] == "peers":
        peer_plan = {case.report(transport): case.expectation(transport)
                     for transport, case in selected_cases(args.workload)}
        if set(reports) != peer_plan.keys():
            raise ValueError("peer matrix does not match the selected workload")
    record_host(args.output)
    passed = run_job(args)
    results = [args.output / report / "result.json" for report in reports]
    if not passed and not peer_plan and not any(result.is_file() for result in results):
        return False
    sections, footprints = collect(results, require_primary=True, peer_plan=peer_plan)
    summary_path.write_text(render_comparisons(sections, footprints) + "\n", encoding="utf-8")
    return passed and not any(section.problem for section in sections)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", required=True, type=json.loads, help="performance job from the CI matrix")
    parser.add_argument("--workload", required=True, choices=WORKLOADS)
    parser.add_argument("--jobs", required=True)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--hyperfine")
    parser.add_argument("--valgrind")
    args = parser.parse_args()
    try:
        return int(not run_and_summarize(args))
    except ValueError as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
