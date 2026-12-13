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
from peer_cases import PEER_WORKLOADS, Mode, selected_cases as peer_cases


GNS_WORKLOADS = ("gns-local", "gns-delegated")
ARM_WORKLOADS = ("arm-lifecycle", "arm-on-demand")
RESOLVER_REPORTS = ("resolver", "resolver-dns")
WORKLOADS = ("all", "ipc", "ipc-allocations", "nat", *ARM_WORKLOADS, *CLI_WORKLOADS, *FS_WORKLOADS, *GNS_WORKLOADS, *DHT_WORKLOADS,
             *PEER_WORKLOADS)
HOST_SUITE_MINUTES = 45
DARWIN_SUITE_MINUTES = {"ipc": 90, "fs": 120}
SETUP_AND_UPLOAD_MINUTES = 15


@dataclass(frozen=True)
class PortableSuite:
    suite: str
    scope: str
    reference_options: tuple[str, ...]
    reports: tuple[str, ...]
    tools: tuple[str, ...]
    native: bool = True
    heap: bool = False

    def job(self):
        return {"suite": self.suite, "scope": self.scope, "reports": " ".join(self.reports),
                "reference_options": " ".join(self.reference_options), "native": self.native,
                "heap": self.heap, "hyperfine": "hyperfine" in self.tools}


def selected_fs_cases(workload, *, heap=False):
    return tuple(case for case in fs_cases(workload, heap=heap) if heap or case.tool != "valgrind")


def cli_reports(selected):
    return tuple(case.report for workload in selected for case in workload.cases)


def portable_suites(workload, *, heap=False):
    plans = []
    if workload in ("all", "ipc"):
        plans.append(PortableSuite("ipc", "performance-local-ipc", IPC_REFERENCE_OPTIONS, NATIVE_REPORTS,
                                   ("hyperfine", "psutil")))
    selected_fs = selected_fs_cases(workload, heap=heap)
    if selected_fs:
        tools = tuple(tool for tool, needed in (
            ("hyperfine", any(case.tool == "hyperfine" for case in selected_fs)),
            ("psutil", any(case.mode in ("publish", "download") for case in selected_fs)),
        ) if needed)
        scope = {"all": "fs-native", "fs-publish": "fs-publish", "fs-download": "fs-download"}.get(workload, "fs-scan")
        plans.append(PortableSuite("fs", scope, fs_reference_options(selected_fs),
                                   tuple(case.report for case in selected_fs), tools,
                                   native=any(case.tool != "valgrind" for case in selected_fs),
                                   heap=any(case.tool == "valgrind" for case in selected_fs)))
    if selected_cli := cli_workloads(workload):
        scope = "performance-cli" if workload == "all" else workload
        plans.append(PortableSuite("cli", scope, tuple(item.reference_option for item in selected_cli),
                                   cli_reports(selected_cli), ("hyperfine",)))
    return tuple(plans)


def freebsd_matrix(workload, desktop_matrix):
    plans = portable_suites(workload)
    hosts = [host for host in desktop_matrix["include"] if host["system"] == "FreeBSD"]
    if plans and not hosts:
        raise ValueError("desktop matrix has no FreeBSD guest")
    return {"include": [{**host, "suite": plan.suite, "psutil": "psutil" in plan.tools}
                        for host in hosts for plan in plans]}


def matrix(workload, desktop_matrix):
    hosts = tuple(host for host in desktop_matrix["include"] if host["system"] in {"Linux", "Darwin"})

    def require_host(system, machine):
        choices = [host for host in hosts if (host["system"], host["machine"]) == (system, machine)]
        if len(choices) != 1:
            raise ValueError(f"expected one desktop profile for {system} {machine}")
        return choices[0]

    linux = require_host("Linux", "x86_64")
    jobs = []

    def add_job(host, job, timeout_minutes=HOST_SUITE_MINUTES):
        profile = {key: host[key] for key in ("name", "runner", "target")}
        jobs.append({**profile, **job, "suite_minutes": timeout_minutes,
                     "timeout_minutes": timeout_minutes + SETUP_AND_UPLOAD_MINUTES})

    def add(suite, scope, reports, reference_options, *, host=linux, native=True, heap=False,
            timeout_minutes=HOST_SUITE_MINUTES, **features):
        add_job(host, {"suite": suite, "scope": scope, "reports": " ".join(reports),
                       "reference_options": " ".join(reference_options), "native": native, "heap": heap, **features},
                timeout_minutes)

    if workload in ("all", "ipc", "ipc-allocations"):
        native, heap = workload != "ipc-allocations", workload != "ipc"
        reports = NATIVE_REPORTS + NAT_REPORTS + RESOLVER_REPORTS if native else ()
        if heap:
            reports += HEAP_REPORTS
        options = (*IPC_REFERENCE_OPTIONS, *NAT_REFERENCE_OPTIONS, "--with-resolver") if native else ("--with-datastore",)
        add("ipc", "performance-ipc" if native else "datastore", reports, options,
            native=native, heap=heap, hyperfine=native, nat=native, resolver=native)
    if workload == "nat":
        add("ipc", "nat", NAT_REPORTS, NAT_REFERENCE_OPTIONS, native=False, hyperfine=False, nat=True)
    for host in hosts:
        budgets = DARWIN_SUITE_MINUTES if host["system"] == "Darwin" else {}
        for plan in portable_suites(workload, heap=host == linux):
            if plan.suite != "ipc" or host != linux:
                add_job(host, plan.job(), budgets.get(plan.suite, HOST_SUITE_MINUTES))
    if workload in ("all", *ARM_WORKLOADS):
        selected = ARM_WORKLOADS if workload == "all" else (workload,)
        add("arm", "arm", selected, ("--with-arm",), hyperfine="arm-lifecycle" in selected)
    selected_dht = dht_cases(workload)
    if selected_dht:
        add("dht", "dht", (case.report for case in selected_dht), ("--with-dht",))
    if workload in ("all", *GNS_WORKLOADS):
        selected = GNS_WORKLOADS if workload == "all" else (workload,)
        add("gns", "gns", selected, ("--with-gns",), hyperfine="gns-local" in selected)
    if selected := peer_cases(workload):
        transports = tuple(dict.fromkeys(transport for transport, _ in selected))
        add("peers", "peers", (case.report(transport) for transport, case in selected),
            (f"--with-peer-{transport}" for transport in transports),
            native=any(case.mode is not Mode.HEAP for _, case in selected),
            heap=any(case.mode is Mode.HEAP for _, case in selected),
            timeout_minutes=90 * len(transports))
    if not jobs:
        raise ValueError(f"unknown performance workload: {workload}")
    return {"include": jobs}


def host_jobs(workload, desktop, target):
    if any(host["system"] == "FreeBSD" and host["target"] == target for host in desktop["include"]):
        jobs = [plan.job() | {"psutil": "psutil" in plan.tools} for plan in portable_suites(workload)]
    else:
        jobs = [job for job in matrix(workload, desktop)["include"] if job["target"] == target]
    if not jobs:
        raise ValueError(f"{workload} is not supported on {target}")
    return jobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=WORKLOADS)
    args = parser.parse_args()
    desktop = json.load(sys.stdin)
    native = matrix(args.workload, desktop)
    guests = freebsd_matrix(args.workload, desktop)
    print("matrix=" + json.dumps(native, separators=(",", ":")))
    print("freebsd=" + (json.dumps(guests, separators=(",", ":")) if guests["include"] else ""))


if __name__ == "__main__":
    main()
