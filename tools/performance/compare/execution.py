"""Retain measurements or a diagnostic report after retiring owned actors."""
from contextlib import contextmanager
import json
import signal
import sys

from daemon_compare.cases import UpstreamBlocked
from inputs import Inputs


def failure_message(error):
    return f"{type(error).__name__}: {error}"


@contextmanager
def recording(output, report, *, complete=None, on_success=None):
    """Bind run inputs and publish the report after their final verification.

    An optional completion check can fail an aggregate run whose cases
    recorded their own failures and completed normal cleanup. The success hook
    runs after input verification, before the report is written.
    """
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report["status"] = "failed"
    for field in ("failure", "input_failure", "inputs_verified", "blocker"):
        report.pop(field, None)
    inputs = None
    completed = False
    blocker = None

    def bind(reference, profile, **selection):
        nonlocal inputs
        inputs = Inputs.load(reference, profile, output, report, **selection)
        return inputs

    def interrupted(signum, _frame):
        raise InterruptedError(f"benchmark interrupted by signal {signum}")

    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        yield bind
        completed = complete is None or bool(complete())
    except UpstreamBlocked as error:
        blocker = str(error)
        print(f"{output.name}: upstream blocker: {blocker}", file=sys.stderr)
    except (Exception, KeyboardInterrupt) as error:
        report["failure"] = failure_message(error)
        print(f"{output.name}: {report['failure']}", file=sys.stderr)
    finally:
        signal.signal(signal.SIGTERM, previous)
        if inputs is None:
            report["input_failure"] = "Benchmark inputs were not bound"
        else:
            try:
                inputs.verify()
            except (Exception, KeyboardInterrupt) as error:
                report["input_failure"] = failure_message(error)
                print(f"{output.name}: input verification: {report['input_failure']}", file=sys.stderr)
            else:
                report["inputs_verified"] = True
                if blocker:
                    report.update(status="blocked", blocker=blocker)
                elif completed:
                    try:
                        if on_success is not None:
                            on_success()
                    except (Exception, KeyboardInterrupt) as error:
                        report["failure"] = failure_message(error)
                        print(f"{output.name}: {report['failure']}", file=sys.stderr)
                    else:
                        report["status"] = "passed"
        with (output / "result.json").open("x", encoding="utf-8") as stream:
            json.dump(report, stream, allow_nan=False, indent=2)
            stream.write("\n")
    print(f"{report['status']}: {output / 'result.json'}")
