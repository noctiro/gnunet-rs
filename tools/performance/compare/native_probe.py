"""Validate a bounded transcript from a common native benchmark client."""
from dataclasses import dataclass
import re
import time


_FIELDS = ("operations", "elapsed_ns", "p50_ns", "p95_ns", "p99_ns", "payload_bytes", "window", "driver_cpu_ns")
PACED_COUNTS = ("offered_operations", "offer_window_ns", "backpressured_operations",
                "scheduler_missed_operations", "late_operations")
_OUTCOME_COUNTS = ("on_time_operations", "scheduler_missed_operations", "backpressured_operations")
PACED_SHARES = tuple(f"{field}_percent" for field in _OUTCOME_COUNTS)
_LATENCIES = ("p50_ns", "p95_ns", "p99_ns")
_SECOND_NS = 10**9
_MILLISECOND_NS = 10**6


@dataclass(frozen=True)
class PacedLoad:
    """The common load and deadlines checked before either peer can start."""

    offer_rate: int
    ack_deadline_ms: int
    drain_timeout_ms: int

    def __post_init__(self):
        for name, maximum in (("offer_rate", 10_000), ("ack_deadline_ms", 30_000), ("drain_timeout_ms", 30_000)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"--{name.replace('_', '-')} must be between 1 and {maximum}")

    def offer_window_ns(self, operations):
        return (operations * _SECOND_NS + self.offer_rate - 1) // self.offer_rate

    def drain_deadline_ns(self, operations):
        return self.offer_window_ns(operations) + self.drain_timeout_ms * _MILLISECOND_NS

    def arguments(self):
        return tuple(map(str, (self.offer_rate, self.ack_deadline_ms, self.drain_timeout_ms)))


def _pattern(prefix, fields):
    return re.compile(prefix + b"".join(b" " + key.encode() + rb"=([0-9]{1,20})" for key in fields) + rb"\n")


_DONE = _pattern(b"DONE", _FIELDS)
_PACED = _pattern(b"PACED", _FIELDS + PACED_COUNTS)


def result(line, *, operations, window, payload_bytes, pace=None):
    match = (_PACED if pace is not None else _DONE).fullmatch(line)
    if match is None:
        raise ValueError("native probe did not report a valid result")
    row = dict(zip(_FIELDS + PACED_COUNTS if pace is not None else _FIELDS, map(int, match.groups()), strict=True))
    completed = row["operations"]
    if (row["window"] != window or row["payload_bytes"] != payload_bytes
            or not all(value < 1 << 64 for value in row.values())
            or (completed and not 0 < row["p50_ns"] <= row["p95_ns"] <= row["p99_ns"] <= row["elapsed_ns"])
            or (not completed and any(row[key] != 0 for key in _LATENCIES))):
        raise ValueError("native probe reported inconsistent work or timing")
    if pace is not None:
        planned = pace.offer_window_ns(operations)
        if (row["offered_operations"] != operations or row["offer_window_ns"] != planned
                or not planned <= row["elapsed_ns"] < pace.drain_deadline_ns(operations)
                or completed + row["backpressured_operations"] + row["scheduler_missed_operations"] != operations
                or row["late_operations"] > completed):
            raise ValueError("native probe reported inconsistent paced work or timing")
        row["on_time_operations"] = completed - row["late_operations"]
        row["on_time_operations_per_second"] = row["on_time_operations"] * _SECOND_NS / planned
        for share, count in zip(PACED_SHARES, _OUTCOME_COUNTS, strict=True):
            row[share] = 100 * row[count] / operations
        if completed:
            for key, percentile in zip(_LATENCIES, (50, 95, 99), strict=True):
                rank = (percentile * completed + 99) // 100
                if (row[key] <= pace.ack_deadline_ms * _MILLISECOND_NS) != (rank <= row["on_time_operations"]):
                    raise ValueError("native probe's latency and late ACK count disagree")
        else:
            row.update(dict.fromkeys(_LATENCIES))
    elif completed != operations:
        raise ValueError("native probe reported inconsistent work or timing")
    row["operations_per_second"] = completed * _SECOND_NS / row["elapsed_ns"]
    row["verified_payload_bytes_per_second"] = row["operations_per_second"] * payload_bytes
    return row


class Transcript:
    """Read complete records, including a final record flushed before exit."""

    def __init__(self, owner, *, companion=None):
        self.owner = owner
        self.companion = companion
        self.offset = 0

    def _read(self, stream, size):
        stream.seek(self.offset)
        line = stream.readline(size + 1)
        if len(line) > size:
            raise ValueError(f"oversized probe record: {self.owner['row']['name']}")
        if not line.endswith(b"\n"):
            return None
        self.offset += len(line)
        return line

    def read(self, deadline, *, size):
        name = self.owner["row"]["name"]
        with self.owner["out_path"].open("rb") as stream:
            while (remaining := deadline - time.monotonic()) > 0:
                if (line := self._read(stream, size)) is not None:
                    return line
                if (code := self.owner["process"].poll()) is not None:
                    if (line := self._read(stream, size)) is not None:
                        return line
                    raise ValueError(f"{name} exited before its next record (status {code})")
                if self.companion is not None and (code := self.companion["process"].poll()) is not None:
                    other = self.companion["row"]["name"]
                    raise ValueError(f"{other} exited while waiting for {name} (status {code})")
                time.sleep(min(.001, remaining))
        raise TimeoutError(f"{name} transcript deadline elapsed")

    def exact(self, expected, deadline):
        if self.read(deadline, size=len(expected)) != expected:
            raise ValueError(f"unexpected probe record: {self.owner['row']['name']}, expected {expected!r}")

    def finish(self, harness, deadline):
        child = self.owner["process"]
        code = child.wait(timeout=max(0, deadline - time.monotonic()))
        harness.close_logs(self.owner)
        harness.check(self.owner["row"]["name"] + "-normal-exit",
                      code == 0 and self.owner["out_path"].stat().st_size == self.offset, code)
