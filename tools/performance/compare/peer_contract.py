"""CORE workload choices and coverage of completed peer trials."""
from dataclasses import dataclass
from enum import Enum

from native_probe import PacedLoad
from peer_pairings import MIXED_DEPLOYMENTS, RECEIVER_COMPARISON, SENDER_SECTIONS


ROLES = ("sender", "receiver")
FAMILIES = {"4": ("ipv4",), "6": ("ipv6",), "both": ("ipv4", "ipv6")}
DEFAULT_WARMUP = 256
DEFAULT_TRIALS = 3


class Mode(Enum):
    PAIRED = "paired"
    MIXED = "mixed"
    HEAP = "allocations"
    UNCORKED = "rust-uncorked"

    def profile(self, transport):
        if self is Mode.UNCORKED:
            return f"peer-{transport}-{self.value}"
        suffix = "" if self is Mode.PAIRED else f"-{self.value}"
        return f"core-traffic-direct-{transport}{suffix}"

    @property
    def deployments(self):
        if self is Mode.UNCORKED:
            return {"rust": ("rust", "rust")}
        if self is Mode.MIXED:
            return MIXED_DEPLOYMENTS
        return {side: (side, side) for side in SENDER_SECTIONS}


def batch_size(transport, window, payload_bytes, cork):
    if cork == "bounded":
        if transport == "tcp":
            return min(window, 4)
        if transport == "udp" and payload_bytes <= 512:
            return min(window, 2)
    return 1


def paced_completion(batch):
    return "counted-flush-v1" if batch > 1 else "after-acks"


@dataclass(frozen=True)
class ProbeBudget:
    setup: int
    warmup: int
    traffic: int

    @classmethod
    def for_timeout(cls, timeout):
        return cls(min(30, timeout), min(90, timeout), timeout)

    @property
    def watchdog(self):
        return self.setup + self.warmup + self.traffic


@dataclass(frozen=True)
class ExpectedPeer:
    mode: Mode
    settings: dict


def workload_mode(report, expected=None):
    settings = report["settings"]
    transport = settings["transport"]
    if transport not in ("tcp", "udp", "quic"):
        raise ValueError("Unknown peer transport")
    mode = next((item for item in Mode if item.profile(transport) == report["profile"]), None)
    if mode is None or (expected and mode is not expected.mode):
        raise ValueError("Unexpected peer profile")
    if expected:
        for key, value in expected.settings.items():
            if type(settings.get(key)) is not type(value) or settings[key] != value:
                raise ValueError(f"Unexpected peer setting: {key}")
    basis = RECEIVER_COMPARISON if mode is Mode.MIXED else None
    if (report.get("comparison_basis") != basis or report.get("check_only", False) is not (mode is Mode.UNCORKED)
            or set(report["deployment"]) != ({"rust"} if mode is Mode.UNCORKED else SENDER_SECTIONS.keys())):
        raise ValueError("Inconsistent peer deployment")
    if report["families"].keys() - FAMILIES[settings["family"]]:
        raise ValueError("Unexpected address family")
    batch = settings["core_batch"]
    bounded = batch_size(transport, settings["window"], settings["payload_bytes"], "bounded")
    if type(batch) is not int or batch not in (1, bounded):
        raise ValueError("Invalid CORE batch")
    paced = any(key in settings for key in ("offer_rate", "ack_deadline_ms", "drain_timeout_ms", "paced_completion"))
    if ((paced and mode is not Mode.PAIRED) or (expected and paced != ("offer_rate" in expected.settings))
            or (paced and settings.get("paced_completion") != paced_completion(batch))):
        raise ValueError("Inconsistent paced workload")
    if paced:
        PacedLoad(settings["offer_rate"], settings["ack_deadline_ms"], settings["drain_timeout_ms"])
    return mode


def check_family(family, section, settings, mode):
    if ("allocations" in section.get("comparison", {})) != (mode is Mode.HEAP):
        raise ValueError("Unexpected peer measurement type")
    trials = section["trials"]
    count = settings["trials"]
    if type(count) is not int or count < 1 or len(trials) != count:
        raise ValueError("Incomplete peer trials")
    host = "127.0.0.1" if family == "ipv4" else "[::1]"
    for trial in trials:
        backends = trial["backends"]
        if backends.keys() != mode.deployments.keys():
            raise ValueError("Incomplete peer deployment")
        for name, backend in backends.items():
            if backend["cleanup_errors"] != [] or not {"failure", "blocker", "pending_phase"}.isdisjoint(backend):
                raise ValueError(f"Unfinished peer deployment: {name}")
            if settings["transport"] == "tcp":
                addresses = (backend["circuit"][key] for key in ("source", "destination"))
            else:
                addresses = (backend["udp_bindings"][role]["address"] for role in ROLES)
            if any(address.rpartition(":")[0] != host for address in addresses):
                raise ValueError(f"Wrong address family: {name}")
            if mode is Mode.UNCORKED:
                traffic = backend["verified_traffic"]
                if any(traffic[key] != settings[key] for key in ("operations", "payload_bytes")):
                    raise ValueError("Incomplete uncorked traffic")
