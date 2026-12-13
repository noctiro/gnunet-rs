"""Run a workload on this host or execute one job from the CI matrix."""

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
from tempfile import mkdtemp

from commands import CI, COMPARE, run
from matrix import RESOLVER_REPORTS, WORKLOADS, host_jobs
from peer_cases import selected_cases
from summary import collect, render_comparisons


def build_actor(jobs, app, receipt, *options):
    return run(COMPARE / "build_actor.py", "--app", app, "--output", receipt, *options, cargo_jobs=jobs)


def resolver(args, reference):
    actor = args.output / "build/resolver.json"
    if not build_actor(args.jobs, "gnunet-service-resolver", actor):
        return False
    passed = True
    for profile in RESOLVER_REPORTS:
        passed &= run(COMPARE / "run.py", *reference, "--profile", profile,
                      "--operations", "2000", "--timeout", "90", "--rust-service-build", actor,
                      "--output", args.output / profile, network="resolver", system_python=True)
    return passed


def run_timed_profiles(args, reference, script, build_dir, timed_profile, *, build_options=(), network=None):
    actors = args.output / "build" / build_dir
    if not run(script, "build-actors", "--output", actors, *build_options, cargo_jobs=args.jobs):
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
            return run(CI / "cli_cases.py", *workload, *reference, *output, *hyperfine, cargo_jobs=args.jobs)
        case "ipc":
            options = ("--native", "--require-cli") if job["native"] else ()
            if job.get("nat"):
                options += ("--nat",)
            if options or valgrind:
                passed = run(CI / "local_ipc.py", *reference, *output, *options, *hyperfine, *valgrind,
                             cargo_jobs=args.jobs)
            else:
                print("IPC allocation comparisons require Valgrind", file=sys.stderr)
                passed = False
            if job.get("resolver"):
                passed &= resolver(args, reference)
            return passed
        case "fs":
            options = ("--heap",) if job["heap"] else ()
            return run(CI / "fs_cases.py", *workload, *reference, *output, *options, *hyperfine, *valgrind,
                       cargo_jobs=args.jobs)
        case "arm":
            return run_timed_profiles(args, reference, COMPARE / "arm_lifecycle.py", "arm", "arm-lifecycle")
        case "gns":
            options = ("--with-cli",) if hyperfine else ()
            return run_timed_profiles(args, reference, COMPARE / "gns_local.py", "gns", "gns-local",
                                      build_options=options, network="gns_local")
        case "dht":
            dht, pils = (args.output / "build" / f"{name}.json" for name in ("dht", "pils"))
            return (build_actor(args.jobs, "gnunet-service-dht", dht, "--no-default-features", "--features", "sqlite")
                    and build_actor(args.jobs, "gnunet-service-pils", pils)
                    and run(CI / "dht_cases.py", *workload, *reference, *output, "--rust-service-build", dht,
                            "--rust-pils-build", pils, system_python=True))
        case "peers":
            node, hello = (args.output / "build" / f"peer-{name}.json" for name in ("node", "hello"))
            return (build_actor(args.jobs, "gnunet-node", node) and build_actor(args.jobs, "gnunet-hello", hello)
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


def local_jobs(workload):
    desktop = json.loads(subprocess.check_output([sys.executable, "-I", "-B", CI.parent / "desktop", "matrix"]))
    target = subprocess.check_output(["rustc", "--print", "host-tuple"], text=True).strip()
    return host_jobs(workload, desktop, target)


def run_local(args):
    jobs = local_jobs(args.workload)
    if args.plan:
        for job in jobs:
            tools = [name for name, flag in (("hyperfine", "hyperfine"), ("valgrind", "heap"), ("psutil", "psutil"))
                     if job.get(flag)]
            print(f"{job['suite']}: --build-type release {job['reference_options']}\n"
                  f"  measurement tools: {', '.join(tools) or 'none'}\n  reports: {job['reports']}")
        return True
    reference = args.reference or os.environ.get("GNUNET_REFERENCE_BUILD")
    if not reference or not Path(reference).is_file():
        raise ValueError("provide an existing C build receipt with --reference PATH or GNUNET_REFERENCE_BUILD")
    if args.output is None:
        parent = Path("target/performance")
        parent.mkdir(parents=True, exist_ok=True)
        output = Path(mkdtemp(prefix=f"{args.workload}-", dir=parent))
    else:
        output = args.output
        output.mkdir(parents=True, exist_ok=False)
    passed = True
    for job in jobs:
        destination = output / job["suite"] if args.workload == "all" else output
        print(f"{job['suite']}: {destination}", flush=True)
        suite = argparse.Namespace(
            job=job, workload=args.workload, reference=Path(reference), output=destination,
            jobs=args.jobs,
            hyperfine=(args.hyperfine or shutil.which("hyperfine")) if job.get("hyperfine") else None,
            valgrind=(args.valgrind or shutil.which("valgrind")) if job["heap"] else None,
        )
        passed &= run_and_summarize(suite)
    return passed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", nargs="?", choices=WORKLOADS, metavar="WORKLOAD", help=", ".join(WORKLOADS))
    parser.add_argument("--plan", action="store_true", help="show local suites, C build options, tools and reports")
    parser.add_argument("--job", type=json.loads, help="performance job from the CI matrix")
    parser.add_argument("--workload", dest="ci_workload", choices=WORKLOADS, metavar="NAME", help="workload for --job")
    parser.add_argument("--jobs", type=int, help="Rust build jobs (default: inherit Cargo settings)")
    parser.add_argument("--reference", type=Path, help="C build receipt (local default: GNUNET_REFERENCE_BUILD)")
    parser.add_argument("--output", type=Path, help="new local directory (default: unique path in target/performance)")
    parser.add_argument("--hyperfine")
    parser.add_argument("--valgrind")
    args = parser.parse_args(argv)
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        if args.workload is not None:
            if args.job is not None or args.ci_workload is not None:
                parser.error("use a local WORKLOAD or --job with --workload, not both")
            return int(not run_local(args))
        if args.plan or not all((args.job, args.ci_workload, args.jobs, args.reference, args.output)):
            parser.error("specify WORKLOAD or use --job with --workload, --jobs, --reference and --output")
        args.workload = args.ci_workload
        return int(not run_and_summarize(args))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
