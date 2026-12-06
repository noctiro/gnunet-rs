"""Run an archive-linked Mac app twice without opening the UI."""

import argparse
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from lifecycle import validate_receipt


NATIVE_PROFILES = {"macosx": "macOS", "maccatalyst": "Mac Catalyst"}


def probe(executable, output, scratch):
    state, ipc = scratch / "state", scratch / "ipc"
    state.mkdir(mode=0o700)
    ipc.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    identities = []
    for stage, outbound in enumerate((False, True), start=1):
        token = uuid4().hex
        option = "--gnunet-outbound-lifecycle-probe" if outbound else "--gnunet-lifecycle-probe"
        console = output / f"app-{stage}.log"
        try:
            with console.open("x", encoding="utf-8") as log:
                subprocess.run(
                    (executable, option, token, state, ipc),
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    timeout=45, check=True,
                )
            text = (state / f"gnunet-lifecycle-{token}.json").read_text(encoding="utf-8")
            (output / f"receipt-{stage}.json").write_text(text, encoding="utf-8")
            identities.append(validate_receipt(text, token, outbound=outbound))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"Launch {stage}: {error} (console: {console})") from error
    if identities[0] != identities[1]:
        raise RuntimeError("Node identity changed between launches")
    return identities[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("profile", choices=NATIVE_PROFILES)
    parser.add_argument("executable", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    version = platform.mac_ver()[0]
    name = NATIVE_PROFILES[args.profile]
    if not version:
        raise SystemExit("The native Apple SDK probe requires macOS")
    try:
        with TemporaryDirectory(prefix="gnunet-mac.", dir="/private/tmp") as directory:
            peer = probe(args.executable, args.output, Path(directory))
        with (args.output / "host.json").open("x", encoding="utf-8") as record:
            json.dump({
                "profile": args.profile, "platform": name, "version": version,
                "arch": platform.machine(), "peer": peer,
            }, record)
            record.write("\n")
    except (OSError, RuntimeError) as error:
        raise SystemExit(f"{name}: {error}") from error
    print(f"{name}: node ready and stopped in listening and outbound modes with the same peer identity")


if __name__ == "__main__":
    main()
