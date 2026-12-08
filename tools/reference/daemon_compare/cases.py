"""Run the declared cases of one native client/service comparison."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys

from build_reference import BUILD_ORIGINS, save
from .profiles import PROFILES
from .unix_credentials import supported


class UpstreamBlocked(Exception):
    """A known upstream defect observed after all other case checks completed."""


def failure_text(error):
    return "; ".join((f"{type(error).__name__}: {error}", *getattr(error, "__notes__", ())))


@contextmanager
def comparison_case(rows, name, **fields):
    row = rows[name]
    if row["status"] != "pending":
        raise ValueError(f"comparison case already attempted: {name}")
    row.update(status="failed", **fields)
    try:
        yield row
    except InterruptedError:
        raise
    except UpstreamBlocked as error:
        row.update(status="blocked", blocker=str(error))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        row["failure"] = failure_text(error)
    else:
        row["status"] = "passed"


def comparison_main(description, profile, run, *, actors=("rust-client", "rust-service"),
                    pidfds=False, add_options=None, select_cases=False, credential_hosts=("Linux",),
                    alternate_profiles=()):
    profiles = (profile, *alternate_profiles)
    parser = argparse.ArgumentParser(description=description)
    for name in ("reference", *actors, "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    if alternate_profiles:
        parser.add_argument("--comparison-profile", choices=profiles, default=profile)
    parser.add_argument("--expect-origin", choices=BUILD_ORIGINS, help="require this kind of reference build")
    if add_options is not None:
        add_options(parser)
    if select_cases:
        choices = tuple(dict.fromkeys(case for value in profiles for case in PROFILES[value].cases))
        parser.add_argument("--case", choices=choices, action="append",
                            help="run only this case; repeat to select multiple cases")
    args = parser.parse_args()
    contract = PROFILES[args.comparison_profile if alternate_profiles else profile]
    host = platform.system()
    if credential_hosts is not None and (host not in credential_hosts or not supported(host)):
        parser.error(f"requires Unix socket peer credentials on {', '.join(credential_hosts)}")
    if pidfds and not (hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")):
        parser.error("requires Linux pidfds for managed process retirement")

    selected = set(args.case) if select_cases and args.case else set(contract.cases)
    if unsupported := selected - set(contract.cases):
        parser.error(f"cases outside the selected comparison profile: {', '.join(sorted(unsupported))}")
    cases = tuple(case for case in contract.cases if case in selected)
    report = execute(args, contract.kind, run, contract.group, cases)
    print(json.dumps({"status": report["status"], "result": str(args.output / "result.json")}))
    return 0 if report["status"] == "passed" else 1


def execute(args, kind, run, group, cases):
    def interrupted(_signum, _frame):
        raise InterruptedError("daemon comparison interrupted")

    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700)
    rows = {name: {"status": "pending"} for name in cases}
    report = {"kind": kind, "schema": 1, "status": "failed", group: rows}
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        run(args, report)
        if rows and rows.keys() == set(cases):
            statuses = {row["status"] for row in rows.values()}
            if statuses == {"passed"}:
                report["status"] = "passed"
            elif statuses <= {"passed", "blocked"}:
                report.update(status="blocked", blockers=sorted({
                    row["blocker"] for row in rows.values() if row["status"] == "blocked"
                }))
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = failure_text(error)
    finally:
        signal.signal(signal.SIGTERM, previous)
        save(args.output / "result.json", report)
    return report
