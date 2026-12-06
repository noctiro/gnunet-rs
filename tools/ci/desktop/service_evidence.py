"""Verify the lifecycle records retained by the desktop service-manager probes."""

from pathlib import Path
import re


READY = re.compile(rb"READY ([0-9a-f]{64}) tcp=none udp=none")
ZERO_IDENTITY = b"0" * 64
# Successful probes retain two start/stop cycles plus service-manager diagnostics.
MAX_LOG_BYTES = 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
CYCLES = 2


def validate_service_log(path: Path) -> dict[str, str | int]:
    """Return the peer identity and count of complete start and stop cycles."""
    peer = None
    records = 0
    consumed = 0
    with path.open("rb") as stream:
        for number, raw in enumerate(iter(lambda: stream.readline(MAX_LINE_BYTES + 1), b""), 1):
            consumed += len(raw)
            if len(raw) > MAX_LINE_BYTES or consumed > MAX_LOG_BYTES:
                raise ValueError(f"{path}: service log exceeds its size limit")
            line = raw.removesuffix(b"\n").removesuffix(b"\r")
            fields = line.split(None, 1)
            if not fields or fields[0] not in (b"READY", b"STOPPED"):
                continue
            if records == CYCLES * 2 or not raw.endswith(b"\n"):
                raise ValueError(f"{path}:{number}: unexpected service lifecycle record")
            if records % 2 == 0:
                ready = READY.fullmatch(line)
                if not ready or ready[1] == ZERO_IDENTITY:
                    raise ValueError(f"{path}:{number}: expected valid service readiness")
                if peer is not None and ready[1] != peer:
                    raise ValueError(f"{path}:{number}: restarted service changed peer identity")
                peer = ready[1]
            elif line != b"STOPPED":
                raise ValueError(f"{path}:{number}: expected service retirement")
            records += 1
    if records != CYCLES * 2 or peer is None:
        raise ValueError(f"{path}: expected {CYCLES} complete service lifecycle cycles")
    return {"peer_identity": peer.decode("ascii"), "completed_cycles": CYCLES}
