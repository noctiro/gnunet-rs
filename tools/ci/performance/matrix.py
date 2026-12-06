"""Select the benchmark suites, reference builds, and expected artifacts for CI."""
import argparse
from dataclasses import dataclass
import json
import sys

from cli_cases import CLI_WORKLOADS, workloads as cli_workloads
from dht_cases import DHT_WORKLOADS, cases as dht_cases
from fs_cases import FS_WORKLOADS, cases as fs_cases, reference_options as fs_reference_options
from local_ipc import (HEAP_REPORTS, NAT_REPORTS, NAT_REFERENCE_OPTIONS, NATIVE_REPORTS,
                       REFERENCE_OPTIONS as IPC_REFERENCE_OPTIONS)
from peer_cases import PEER_WORKLOADS, TRANSPORTS, cases as peer_cases


GNS_WORKLOADS = ("gns-local", "gns-delegated")
ARM_WORKLOADS = ("arm-lifecycle", "arm-on-demand")
WORKLOADS = ("all", "ipc", "ipc-allocations", "nat", *ARM_WORKLOADS, *CLI_WORKLOADS, *FS_WORKLOADS, *GNS_WORKLOADS, *DHT_WORKLOADS,
             *PEER_WORKLOADS)


@dataclass(frozen=True)
class FreeBsdPlan:
    suite: str
    reference_options: tuple[str, ...]
    reports: tuple[str, ...]
    tools: tuple[str, ...]


def selected_fs_cases(workload, *, heap=False):
    return tuple(case for case in fs_cases(workload, heap=heap) if heap or case.tool != "valgrind")


def cli_reports(selected):
    return tuple(case.report for workload in selected for case in workload.cases)


def freebsd_plans(workload):
    """Keep each FreeBSD guest build and its comparisons scoped to one suite."""
    plans = []
    if workload in ("all", "ipc"):
        plans.append(FreeBsdPlan("ipc", IPC_REFERENCE_OPTIONS, NATIVE_REPORTS, ("hyperfine", "psutil")))
    selected_fs = selected_fs_cases(workload)
    if selected_fs:
        tools = []
        for case in selected_fs:
            if case.tool == "hyperfine":
                tools.append("hyperfine")
            if case.mode in ("publish", "download"):
                tools.append("psutil")
        plans.append(FreeBsdPlan("fs", fs_reference_options(selected_fs),
                                tuple(case.report for case in selected_fs), tuple(dict.fromkeys(tools))))
    if selected_cli := cli_workloads(workload):
        plans.append(FreeBsdPlan("cli", tuple(item.reference_option for item in selected_cli),
                                cli_reports(selected_cli), ("hyperfine",)))
    return tuple(plans)


def freebsd_matrix(workload, desktop_matrix):
    plans = freebsd_plans(workload)
    hosts = [host for host in desktop_matrix["include"] if host["system"] == "FreeBSD"]
    if plans and not hosts:
        raise ValueError("desktop matrix has no FreeBSD guest")
    return {"include": [{**host, "suite": plan.suite} for host in hosts for plan in plans]}


def matrix(workload, desktop_matrix):
    hosts = tuple(host for host in desktop_matrix["include"] if host["system"] in {"Linux", "Darwin"})

    def require_host(system, machine):
        choices = [host for host in hosts if (host["system"], host["machine"]) == (system, machine)]
        if len(choices) != 1:
            raise ValueError(f"expected one desktop profile for {system} {machine}")
        return choices[0]

    linux = require_host("Linux", "x86_64")
    jobs = []

    def add(suite, scope, reports, reference_options, *, host=linux, native=True, heap=False, **features):
        profile = {key: host[key] for key in ("name", "runner", "target")}
        jobs.append({**profile, "suite": suite, "scope": scope,
                     "reports": " ".join(reports), "reference_options": " ".join(reference_options),
                     "native": native, "heap": heap, **features})

    if workload in ("all", "ipc", "ipc-allocations"):
        native, heap = workload != "ipc-allocations", workload != "ipc"
        reports = NATIVE_REPORTS + NAT_REPORTS + ("resolver", "resolver-dns") if native else ()
        if heap:
            reports += HEAP_REPORTS
        options = (*IPC_REFERENCE_OPTIONS, *NAT_REFERENCE_OPTIONS, "--with-resolver") if native else ("--with-datastore",)
        add("ipc", "performance-ipc" if native else "datastore", reports, options,
            native=native, heap=heap, hyperfine=native, nat=native, resolver=native)
        if native:
            for host in hosts:
                if host != linux:
                    add("ipc", "performance-local-ipc", NATIVE_REPORTS, IPC_REFERENCE_OPTIONS,
                        host=host, hyperfine=True)
    if workload == "nat":
        add("ipc", "nat", NAT_REPORTS, NAT_REFERENCE_OPTIONS, native=False, hyperfine=False, nat=True)
    if selected_cli := cli_workloads(workload):
        for host in hosts:
            scope = "performance-cli" if workload == "all" else workload
            add("cli", scope, cli_reports(selected_cli), (item.reference_option for item in selected_cli),
                host=host, hyperfine=True)
    if workload in ("all", *ARM_WORKLOADS):
        selected = ARM_WORKLOADS if workload == "all" else (workload,)
        add("arm", "arm", selected, ("--with-arm",), hyperfine="arm-lifecycle" in selected)
    if workload in ("all", *FS_WORKLOADS):
        for host in hosts:
            selected = selected_fs_cases(workload, heap=host == linux)
            if selected:
                scope = {"all": "fs-native", "fs-publish": "fs-publish", "fs-download": "fs-download"}.get(
                    workload, "fs-scan")
                add("fs", scope, (case.report for case in selected), fs_reference_options(selected), host=host,
                    native=any(case.tool != "valgrind" for case in selected),
                    heap=any(case.tool == "valgrind" for case in selected),
                    hyperfine=any(case.tool == "hyperfine" for case in selected))
    selected_dht = dht_cases(workload)
    if selected_dht:
        add("dht", "dht", (case.report for case in selected_dht), ("--with-dht",))
    if workload in ("all", *GNS_WORKLOADS):
        selected = GNS_WORKLOADS if workload == "all" else (workload,)
        add("gns", "gns", selected, ("--with-gns",), hyperfine="gns-local" in selected)
    for transport in TRANSPORTS:
        selected = peer_cases(workload, transport)
        if selected:
            add(f"{transport}-peers", f"peer-{transport}", (case.report(transport) for case in selected),
                (f"--with-peer-{transport}",),
                native=any(not case.heap for case in selected), heap=any(case.heap for case in selected),
                peer_transport=transport)
    if not jobs:
        raise ValueError(f"unknown performance workload: {workload}")
    return {"include": jobs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        subparser = commands.add_parser(name, help=help_text)
        subparser.add_argument("workload", choices=WORKLOADS)
        return subparser

    command("plan", "emit the host and guest matrix outputs from the desktop inventory on stdin")
    plan_fields = command("freebsd-plan", "print a field of one guest benchmark job")
    plan_fields.add_argument("suite")
    plan_fields.add_argument("field", choices=("reference-options", "reports", "tools"))
    args = parser.parse_args()
    if args.command == "plan":
        desktop = json.load(sys.stdin)
        native = matrix(args.workload, desktop)
        guests = freebsd_matrix(args.workload, desktop)
        print("matrix=" + json.dumps(native, separators=(",", ":")))
        print("freebsd=" + (json.dumps(guests, separators=(",", ":")) if guests["include"] else ""))
    else:
        for plan in freebsd_plans(args.workload):
            if plan.suite == args.suite:
                print(" ".join(getattr(plan, args.field.replace("-", "_"))))
                return
        parser.error(f"{args.workload} does not select the FreeBSD {args.suite} suite")


if __name__ == "__main__":
    main()
