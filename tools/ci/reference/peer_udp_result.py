"""Replay a mixed UDP peer comparison against its retained observations."""

from configparser import ConfigParser, Error as ConfigurationError
from dataclasses import dataclass
import json
from pathlib import Path
import re

from reference.daemon_compare.linux_socket import MAX_FDS
from reference.daemon_compare.peer_topology import (
    CASES, C_IPC_SERVICES, C_START_ORDER, HELLO_ATTEMPTS, HELLO_LIMIT, LOOPBACK,
    PEER_CHECKS, SIDES, Transport, checked_hello, configuration, endpoint,
)
from reference.daemon_compare.udp_sockets import UDP_TABLE_BYTES, SocketOwner, match_sockets, udp_rows
from reference.linux_image_mappings import absolute_path

from campaign_artifacts import retained_bytes
from peerstore_result import require_peer_shutdown


PROFILE = "mixed UDP peer"
TRANSPORT = Transport.UDP
OWNERS = {"c": "c-communicator", "rust": "rust-node"}
DAEMONS = ("rust-node", *("c-" + role for role in C_START_ORDER))
PROBES = tuple(side + "-core-probe" for side in SIDES)
MAX_DAEMON_LOG = 1024 * 1024
SOCKET_FD_BYTES = 16 * 1024


@dataclass(frozen=True)
class Artifact:
    path: str
    sha256: str


@dataclass(frozen=True)
class VerifiedCase:
    peers: frozenset[str]
    # Case-relative files actually read by the verifier. Mapped images are
    # checked separately in the run's shared image store.
    artifacts: tuple[Artifact, ...]


class _CaseArtifacts:
    def __init__(self, directory):
        self.directory = directory
        self.verified = {}

    def read(self, ref, name, limit):
        if ref.keys() != {"path", "sha256"} or (name is not None and ref["path"] != name):
            raise ValueError(f"unbound {PROFILE} artifact: {name}")
        path, digest = ref["path"], ref["sha256"]
        raw = retained_bytes(self.directory, path, digest, limit, PROFILE)
        if self.verified.setdefault(path, digest) != digest:
            raise ValueError(f"conflicting {PROFILE} artifact digests: {path}")
        return raw

    def log(self, command, channel, limit):
        return self.read({"path": command[channel], "sha256": command[channel + "_sha256"]}, None, limit)

    def inventory(self):
        return tuple(Artifact(path, digest) for path, digest in sorted(self.verified.items()))


def _read_configuration(artifacts, ref, side):
    raw = artifacts.read(ref, side + ".conf", 16 * 1024)
    parsed = ConfigParser(interpolation=None)
    parsed.optionxform = str
    try:
        parsed.read_string(raw.decode("utf-8"))
    except ConfigurationError as error:
        raise ValueError(f"invalid original {PROFILE} configuration: {side}") from error
    if parsed.defaults():
        raise ValueError(f"changed original {PROFILE} configuration: {side}")
    return {section: dict(parsed[section]) for section in parsed.sections()}


def _require_configuration(actual, expected, side):
    if actual != {section: {key: str(value) for key, value in values.items()} for section, values in expected.items()}:
        raise ValueError(f"changed original {PROFILE} configuration: {side}")


def _descriptors(artifacts, ref, name):
    raw = artifacts.read(ref, name, SOCKET_FD_BYTES)
    sockets = json.loads(raw)
    if (not isinstance(sockets, list) or not 0 < len(sockets) <= MAX_FDS
            or any(not isinstance(pair, list) or len(pair) != 2 or type(pair[0]) is not int
                   or pair[0] < 0 or type(pair[1]) is not int or pair[1] <= 0 for pair in sockets)
            or any(before[0] >= after[0] for before, after in zip(sockets, sockets[1:]))):
        raise ValueError(f"invalid {PROFILE} socket descriptors: {name}")
    return frozenset(inode for _, inode in sockets)


def _require_observation(checks, name, expected):
    observations = [check.get("observation") for check in checks if check["name"] == name]
    if observations != [expected]:
        raise ValueError(f"wrong original {PROFILE} observation: {name}")


def _snapshot(images, command, participant):
    before, after = (command[phase] for phase in ("ready_images", "pre_stop_images"))
    if before != after or before.get("argv") != command["argv"]:
        raise ValueError(f"unbound or changed {PROFILE} live process images: {command['name']}")
    images.require_snapshot(before, participant)


@dataclass(frozen=True)
class _UdpCase:
    """Checked setup and original ownership of the mixed UDP case."""

    family: int
    dialer: str
    listener: str
    host: str
    byteorder: str
    runtime: Path
    config_dir: Path
    configs: dict
    commands: list
    names: list[str]
    checks: list
    owner_pids: dict[str, int]
    peers: dict
    peerstore_exit: int

    @classmethod
    def read(cls, name, row, report, *, live):
        family, dialer = CASES[name]
        listener, = set(SIDES) - {dialer}
        byteorder, network = report["udp_byteorder"], report["network"]
        runtime, uid = Path(row["runtime_root"]), row["owned_uid"]
        if (row["cleanup_errors"] != [] or "failure" in row or (not live and "blocker" in row)
                or row["family"] != family
                or row["dialer"] != dialer or not absolute_path(row["runtime_root"])
                or runtime.parent != Path("/tmp") or not runtime.name.startswith(TRANSPORT.runtime_prefix)
                or type(uid) is not int or uid <= 0 or byteorder not in {"little", "big"}
                or network.keys() != {"parent_netns", "netns"} or network["parent_netns"] == network["netns"]
                or any(type(value) is not int or value <= 0 for value in network.values())):
            raise ValueError(f"invalid {PROFILE} runtime: {name}")

        commands = row["commands"]
        names = [command["name"] for command in commands]
        if (len(names) > len(DAEMONS) + len(PROBES) + 2 + 2 * HELLO_ATTEMPTS
                or names[:len(DAEMONS) + 1] != [*DAEMONS, "pils-identity"]
                or names[-3:] != [*PROBES, "dialer-hello-import"]):
            raise ValueError(f"wrong original {PROFILE} command sequence")
        exports = names[len(DAEMONS) + 1:-3]
        c_export, rust_export = (side + "-hello-export" for side in SIDES)
        c_exports, rust_exports = exports.count(c_export), exports.count(rust_export)
        if (not 0 < c_exports <= HELLO_ATTEMPTS or not 0 < rust_exports <= HELLO_ATTEMPTS
                or exports != [c_export] * c_exports + [rust_export] * rust_exports):
            raise ValueError(f"wrong original {PROFILE} HELLO command sequence")
        pids = [command["pid"] for command in commands]
        if any(type(pid) is not int or pid <= 0 for pid in pids) or len(set(pids)) != len(pids):
            raise ValueError(f"invalid {PROFILE} original process IDs")
        observations = row["checks"]
        peerstore_exit = require_peer_shutdown(row, report, PEER_CHECKS, live=live)

        configs, peers = row["configurations"], row["peers"]
        if configs.keys() != set(SIDES) or peers.keys() != set(SIDES):
            raise ValueError(f"incomplete {PROFILE} configuration or peers")
        rust_config = commands[0]["argv"][6]
        if not absolute_path(rust_config) or Path(rust_config).parts[-2:] != (name, "rust.conf"):
            raise ValueError(f"wrong original {PROFILE} configuration root")
        owner_pids = dict(zip(DAEMONS, pids))
        for service in ("rust-node", *("c-" + role for role in C_IPC_SERVICES)):
            _require_observation(observations, service + "-owns-listener", {"pid": owner_pids[service], "uid": uid})
        return cls(family, dialer, listener, LOOPBACK[family], byteorder, runtime,
                   Path(rust_config).parent, configs, commands, names, observations, owner_pids, peers, peerstore_exit)

    def configuration(self, artifacts, side):
        return _read_configuration(artifacts, self.configs[side], side)

    def require_configuration(self, actual, side, bound, *, auxiliary_v4=None):
        expected, _ = configuration(self.runtime / side, self.family, bound[side][1] if side == "c" else 0,
                                    rust=side == "rust", transport=TRANSPORT, auxiliary_v4=auxiliary_v4)
        _require_configuration(actual, expected, side)

    def require_observation(self, name, expected):
        _require_observation(self.checks, name, expected)


def _require_peer_processes(artifacts, case, bound, participants, images):
    peer_names, identities, hello = {}, {}, {}
    for side in SIDES:
        public, ref = case.peers[side]["peer"], case.peers[side]["hello"]
        raw = artifacts.read(ref, None, HELLO_LIMIT)
        identity = checked_hello(raw, endpoint(*bound[side]), TRANSPORT)
        if identity is None or identity[0].decode("ascii") != public:
            raise ValueError(f"wrong original {PROFILE} signed HELLO: {side}")
        peer_names[side], identities[side], hello[side] = public, identity[1], ref
    if len(set(peer_names.values())) != 2 or bound["c"] == bound["rust"]:
        raise ValueError(f"original {PROFILE} peers must own distinct identities and listeners")

    final_export = {side: len(case.names) - case.names[::-1].index(side + "-hello-export") for side in SIDES}
    for index, command in enumerate(case.commands, 1):
        proc = command["name"]
        daemon, probe = proc in DAEMONS, proc in PROBES
        side = case.dialer if proc == "dialer-hello-import" else (
            "c" if proc == "pils-identity" else proc.split("-", 1)[0])
        conf = str(case.config_dir / case.configs[side]["path"])
        argv = ["-c", conf]
        expected = None
        if proc == "rust-node":
            role = "rust_node"
            root = case.runtime / side
            argv = ["--state-directory", str(root / "state"), "--ipc-directory", str(root / "ipc"),
                    "--config", conf, "--no-dns", TRANSPORT.rust_bind_flag(case.family), endpoint(case.host, 0)]
            expected = (b"READY " + identities[side] +
                        f" tcp=none udp={endpoint(*bound[side])}\nSTOPPED\n".encode("ascii"))
        elif daemon:
            role, argv = proc.replace("-", "_"), [*argv, "-L", "ERROR"]
        elif proc == "pils-identity":
            role, argv = "c_pils_cli", [*argv, "-L", "ERROR", "-1"]
            expected = peer_names[side].encode("ascii") + b"\n"
        elif probe:
            other, = set(SIDES) - {side}
            role = "c_core_peer_client"
            argv.extend((peer_names[side], peer_names[other], "a" if side == "c" else "b",
                         str(case.runtime / side / "core-gate")))
            if side == case.dialer:
                argv.append("dial")
            expected = (f"READY {peer_names[side]}\nPEER {peer_names[other]} SEND_REPORTED RECEIVE_MATCHED\n"
                        .encode("ascii"))
        else:
            role = side + "_hello"
            argv.append("--import-hello" if proc == "dialer-hello-import" else "--export-hello")
        participant = participants[role]
        exit_code = TRANSPORT.c_stop_status if proc == OWNERS["c"] else 0
        if proc == "c-peerstore":
            exit_code = case.peerstore_exit
        status_fields = (command.get("stop_signal") == "SIGTERM" and "timed_out" not in command if daemon else
                         "stop_signal" not in command and ("timed_out" not in command if probe else
                                                           command.get("timed_out") is False))
        if (not absolute_path(participant["path"]) or not re.fullmatch(r"[0-9a-f]{64}", participant["sha256"])
                or command["argv"] != [participant["path"], *argv]
                or command["configuration"] != case.configs[side] or not status_fields
                or command["diagnostic"] is not False
                or command["one_shot"] is not (not daemon) or command["owned_process_group"] is not True
                or type(command["exit_code"]) is not int or command["exit_code"] != exit_code
                or any(field in command for field in ("launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                                                       "deferred_signals", "inherited_fds"))
                or not all(command[channel] == f"{index:02d}-{proc}.{channel}" for channel in ("stdout", "stderr"))
                or ("stdin" in command) != (proc == "dialer-hello-import")):
            raise ValueError(f"unbound original {PROFILE} process: {proc}")
        if images is not None and (daemon or probe):
            _snapshot(images, command, participant)
        raw = artifacts.log(command, "stdout", MAX_DAEMON_LOG if daemon else HELLO_LIMIT)
        artifacts.log(command, "stderr", MAX_DAEMON_LOG)
        if expected is not None and raw != expected:
            raise ValueError(f"wrong exact original {PROFILE} transcript: {proc}")
        if proc.endswith("-hello-export"):
            ref = {"path": command["stdout"], "sha256": command["stdout_sha256"]}
            final = index == final_export[side]
            observed = checked_hello(raw, endpoint(*bound[side]), TRANSPORT)
            if (final and (ref != hello[side] or observed is None)) or (not final and observed is not None):
                raise ValueError(f"wrong final original {PROFILE} HELLO export: {side}")
        elif proc == "dialer-hello-import":
            if command["stdin"] != hello[case.listener] or raw not in (b"HELLO imported.", b"HELLO imported.\n"):
                raise ValueError(f"wrong original {PROFILE} HELLO input")
            case.require_observation("dialer-imported-responder-hello",
                                     {"source": case.listener, "destination": case.dialer, "hello": hello[case.listener]})
    return frozenset(peer_names.values())


def _phase(artifacts, name, capture, case, bound=None):
    if (capture.keys() != {"table", "before", "after"}
            or any(capture[sweep].keys() != set(SIDES) for sweep in ("before", "after"))):
        raise ValueError(f"incomplete {PROFILE} socket sweep: {name}")
    table = artifacts.read(capture["table"], name + ".udp", UDP_TABLE_BYTES)
    if not table.endswith(b"\n"):
        raise ValueError(f"incomplete {PROFILE} socket table: {name}")
    stable = {side: _descriptors(artifacts, capture["before"][side], f"{name}-{side}-before.fds")
                    & _descriptors(artifacts, capture["after"][side], f"{name}-{side}-after.fds")
              for side in SIDES}
    if bound is None:
        bound = {}
        rows = tuple(udp_rows(table, case.family, byteorder=case.byteorder))
        for side in SIDES:
            candidates = [local for state, local, _, inode in rows
                          if state == "07" and local[0] == case.host and local[1] and inode in stable[side]]
            if len(candidates) != 1:
                raise ValueError(f"missing unique original {PROFILE} binding: {side}")
            bound[side], = candidates
    owners = {side: SocketOwner(case.owner_pids[OWNERS[side]], bound[side], stable[side]) for side in SIDES}
    bindings = match_sockets(table, owners, case.family, byteorder=case.byteorder)
    if bindings is None:
        raise ValueError(f"unbound original {PROFILE} sockets: {name}")
    return bound, bindings


def _auxiliary_port(config):
    # C also opens an unpublished IPv4 loopback socket in the IPv6 case.
    bind = config["communicator-udp"]["BINDTO"]
    prefix = endpoint(LOOPBACK[4], 0).removesuffix("0")
    if not re.fullmatch(re.escape(prefix) + r"[1-9][0-9]{0,4}", bind):
        raise ValueError(f"wrong auxiliary IPv4 configuration in original {PROFILE}")
    port = int(bind.removeprefix(prefix))
    if port > 65535:
        raise ValueError(f"wrong auxiliary IPv4 port in original {PROFILE}")
    return port


def _checked_case(directory, name, row, report, images, *, live=False):
    try:
        case = _UdpCase.read(name, row, report, live=live)
        artifacts = _CaseArtifacts(directory)
        evidence = row["udp_evidence"]
        if evidence.keys() != {"ready", "after_exchange"}:
            raise ValueError(f"incomplete {PROFILE} socket phases")
        bound, ready = _phase(artifacts, "ready", evidence["ready"], case)
        if row["udp_bindings"] != ready:
            raise ValueError(f"wrong original {PROFILE} readiness bindings")
        case.require_observation("owned-udp-bindings", ready)
        for side in SIDES:
            config = case.configuration(artifacts, side)
            auxiliary = _auxiliary_port(config) if side == "c" and case.family == 6 else None
            case.require_configuration(config, side, bound, auxiliary_v4=auxiliary)
        peers = _require_peer_processes(artifacts, case, bound, report["participants"], images)
        _, after = _phase(artifacts, "after-exchange", evidence["after_exchange"], case, bound)
        if ready != after:
            raise ValueError(f"original {PROFILE} bindings changed during exchange")
        case.require_observation("original-udp-bindings-retained", after)
        return VerifiedCase(peers, artifacts.inventory())
    except (AttributeError, IndexError, KeyError, TypeError) as error:
        raise ValueError(f"malformed original {PROFILE} evidence: {name}") from error


def replay_peer_udp_case(directory, name, row, report, *, images):
    """Verify the UDP exchange and its retained images; return the case reads."""
    if images is None:
        raise ValueError(f"missing retained {PROFILE} process images")
    return _checked_case(directory, name, row, report, images)


def require_peer_udp_case(directory, name, row, report, *, images):
    return replay_peer_udp_case(directory, name, row, report, images=images).peers


def require_live_peer_udp_case(directory, name, row, report, *, images=None):
    """Verify original UDP bindings and CORE transcripts in a fresh run."""
    return _checked_case(directory, name, row, report, images, live=True).peers
