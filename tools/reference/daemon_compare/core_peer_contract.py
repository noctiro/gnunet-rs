"""Check both original DV CORE API probes' exact application receive events."""
from __future__ import annotations

from typing import NamedTuple

from daemon_compare.identity import parse_peer_line


class ProbeCapture(NamedTuple):
    owner: int
    exit_code: int
    stdout: bytes | bytearray


def _probe(capture, local, remote, middle, role):
    # The C probe emits RECEIVE only after checking the original sender, TEST0
    # frame extent and exact opposite payload. The handoff is a local MQ event.
    opening = [f"OPEN role={role}", f"MIDDLE_INTEREST peer={middle} admission=local-only",
               f"INITIALIZED peer={local} matched=yes"]
    target = f"TARGET peer={remote}"
    payload = f"peer={remote} bytes=16"
    handoff = f"PEER_MQ_HANDOFF {payload} assurance=core-client-queue-only"
    received = f"RECEIVE {payload} matched=yes"
    end = "END passed=yes peer_mq_handoff=yes received=yes reason=complete"
    mandatory = {*opening, target, handoff, received, end}
    duplicate = f"DUPLICATE_RECEIVE {payload}"
    other_disconnect = f"DISCONNECTED peer={middle}"
    lines = capture.stdout.decode("ascii").split("\n")
    if lines.pop() or lines[:len(opening)] != opening or lines[-1] != end:
        raise ValueError(f"CORE {role} probe has an incomplete opening or completion")

    positions = {}
    repeats = 0
    disconnects = 0
    for offset, line in enumerate(lines):
        if line in mandatory:
            if line in positions:
                raise ValueError(f"CORE {role} probe repeated a required event")
            positions[line] = offset
        elif line == duplicate and received in positions:
            repeats += 1
        elif line == other_disconnect and opening[-1] in positions:
            disconnects += 1
        else:
            raise ValueError(f"CORE {role} probe emitted an unexpected or premature event")
    if positions.keys() != mandatory:
        raise ValueError(f"CORE {role} probe did not observe the handoff and exact remote payload")
    if positions[target] >= min(positions[handoff], positions[received]):
        raise ValueError(f"CORE {role} probe reported delivery activity before the target connected")

    return {"owner": capture.owner, "role": role, "local": local, "remote": remote,
            "middle": middle, "exact_lines": list(positions),
            "duplicate_receive_observations": repeats,
            "middle_disconnect_observations": disconnects,
            "peer_mq_handoff_proves_core_ipc_write": False,
            "peer_mq_handoff_is_remote_ack": False}


def validate_dv_receives(peers: dict[str, str], captures: dict[str, ProbeCapture]):
    """Bind opposite deliveries to the two distinct, normally exited probe owners.

    The caller owns the original processes and captured bytes. This check does
    not establish which implementation ran CORE or which route it used.
    """
    if set(peers) != {"a", "b", "c"} or len(set(peers.values())) != 3:
        raise ValueError("CORE probes require three distinct original PILS identities")
    for peer in peers.values():
        parse_peer_line(peer.encode("ascii") + b"\n")
    if set(captures) != {"a", "c"} or captures["a"].owner == captures["c"].owner:
        raise ValueError("CORE probes require two distinct endpoint process captures")
    if any(capture.owner <= 0 or capture.exit_code != 0 for capture in captures.values()):
        raise ValueError("CORE probes require both original processes to exit successfully")
    return [_probe(captures[role], peers[role], peers[other], peers["b"], role)
            for role, other in (("a", "c"), ("c", "a"))]
