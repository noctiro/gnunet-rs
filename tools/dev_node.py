"""Run a disposable foreground node on ephemeral IPv4 loopback ports."""

from contextlib import ExitStack
from pathlib import Path
import signal
import subprocess
import sys

from ci.desktop.node_process import PROCESS_FLAGS, WINDOWS, node_directory, private_directories, stop_foreground
from rust_build.artifacts import CargoArtifacts


INTERRUPTS = (signal.SIGINT, signal.SIGTERM) if WINDOWS else (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def serve(binary):
    interrupted = False
    waiting = False

    def interrupt(_signum, _frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            if waiting:
                raise KeyboardInterrupt

    with ExitStack() as lifetime:
        for signum in INTERRUPTS:
            previous = signal.signal(signum, interrupt)
            lifetime.callback(signal.signal, signum, previous)
        scratch = lifetime.enter_context(node_directory())
        root = Path(scratch).resolve(strict=True)
        state, ipc = root / "state", root / "ipc"
        private_directories(state, ipc)
        if interrupted:
            raise KeyboardInterrupt
        print(f"Temporary state: {state}\nIPC: {ipc}\nPress Ctrl+C to stop.", flush=True)
        process = subprocess.Popen(
            [binary, "--state-directory", state, "--ipc-directory", ipc, "--no-dns",
             "--tcp-bind", "127.0.0.1:0", "--udp4-bind", "127.0.0.1:0"],
            creationflags=PROCESS_FLAGS, start_new_session=not WINDOWS,
        )
        lifetime.callback(stop_foreground, process)
        try:
            waiting = True
            if interrupted:
                raise KeyboardInterrupt
            return process.wait()
        finally:
            waiting = False


def main():
    for signum in INTERRUPTS:
        signal.signal(signum, signal.default_int_handler)
    build = subprocess.run(["cargo", "build", "--locked", "-p", "gnunet-node", "--message-format=json-render-diagnostics"],
                           stdout=subprocess.PIPE, check=False)
    if build.returncode:
        return build.returncode
    return serve(CargoArtifacts(build.stdout).binary("gnunet-node", "apps/gnunet-node/Cargo.toml"))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"dev node: {error}")
