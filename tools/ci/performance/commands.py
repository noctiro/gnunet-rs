"""Run benchmark tools with the suite's interpreter and network isolation."""

from contextlib import contextmanager
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


CI = Path(__file__).resolve().parent
TOOLS = CI.parents[1]
COMPARE = TOOLS / "performance/compare"
sys.path.insert(0, str(COMPARE))
PRIVATE_NETWORK = CI.parent / "reference/with-private-network.sh"


def run(script, *options, network=None, system_python=False, cargo_jobs=None):
    python = shutil.which("python3", path="/usr/bin:/run/current-system/sw/bin") if system_python else sys.executable
    if not python:
        print(f"{script.name} requires system Python 3", file=sys.stderr)
        return False
    command = [python, "-B", script, *options]
    if network:
        command = ["sh", PRIVATE_NETWORK, network, *command]
    overrides = {}
    if cargo_jobs is not None:
        overrides["env"] = {**os.environ, "CARGO_BUILD_JOBS": str(cargo_jobs)}
    print(f"Running: {shlex.join(map(str, command))}", flush=True)
    try:
        return subprocess.run(command, check=False, **overrides).returncode == 0
    except OSError as error:
        print(f"{script.name}: {error}", file=sys.stderr)
        return False


@contextmanager
def build_c_driver(name, reference, output, *options, network=None):
    """Share a temporary C driver across cases; retain only its build diagnostics."""
    script = TOOLS / "reference" / f"build_{name}.py"
    output.mkdir(parents=True, mode=0o700)
    with TemporaryDirectory(prefix="gnunet-performance-driver-") as scratch:
        build = Path(scratch) / output.name
        receipt = build / "build-result.json"
        try:
            succeeded = run(script, "--reference", reference, "--output", build, *options, network=network)
            yield receipt if succeeded else None
        finally:
            for path in (receipt, *build.glob("*.log")):
                if path.is_file():
                    shutil.copy2(path, output / path.name)
