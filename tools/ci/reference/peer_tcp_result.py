"""Replay each mixed TCP case against the original actor and kernel observations."""

from configparser import ConfigParser, Error as ConfigurationError
import json
from pathlib import Path
import re

from reference.daemon_compare.linux_socket import MAX_FDS
from reference.daemon_compare.peer_tcp_contract import (
    CASES, CHECKS, C_IPC_SERVICES, C_START_ORDER, HELLO_ATTEMPTS, HELLO_LIMIT, LOOPBACK,
    RUNTIME_PREFIX, SIDES, SOCKET_FD_BYTES, TCP_TABLE_BYTES, checked_hello,
    configuration, directed_circuit, endpoint, owned_listener, tcp_rows,
)
from reference.linux_image_mappings import absolute_path

from campaign_artifacts import retained_bytes


PROFILE = "mixed TCP peer"
LISTENERS = {"c": "c-communicator", "rust": "rust-node"}
DAEMONS = ("rust-node", *("c-" + role for role in C_START_ORDER))
PROBES = tuple(side + "-core-probe" for side in SIDES)
MAX_DAEMON_LOG = 1024 * 1024


def peer_tcp_case_refs(row):
    """Case-relative retained artifacts; process mappings live in the run store."""
    yield from row["configurations"].values()
    for command in row["commands"]:
        for channel in ("stdout", "stderr"):
            yield {"path": command[channel], "sha256": command[channel + "_sha256"]}
    for evidence in row["tcp_evidence"].values():
        yield evidence["table"]
        for owner in evidence["owners"].values():
            yield owner["sockets"]


def _artifact(directory, ref, name, limit):
    if ref.keys() != {"path", "sha256"} or (name is not None and ref["path"] != name):
        raise ValueError(f"unbound {PROFILE} artifact: {name}")
    return retained_bytes(directory, ref["path"], ref["sha256"], limit, PROFILE)


def _log(directory, command, channel, limit):
    return retained_bytes(directory, command[channel], command[channel + "_sha256"], limit, PROFILE)


def _configuration(directory, ref, side, expected):
    raw = _artifact(directory, ref, side + ".conf", 16 * 1024)
    parsed = ConfigParser(interpolation=None)
    parsed.optionxform = str
    try:
        parsed.read_string(raw.decode("utf-8"))
    except ConfigurationError as error:
        raise ValueError(f"invalid original {PROFILE} configuration: {side}") from error
    actual = {section: dict(parsed[section]) for section in parsed.sections()}
    if parsed.defaults() or actual != {section: {key: str(value) for key, value in values.items()}
                                      for section, values in expected.items()}:
        raise ValueError(f"changed original {PROFILE} configuration: {side}")


def _sockets(directory, phase, capture, owners):
    if capture.keys() != {"table", "owners"} or capture["owners"].keys() != owners.keys():
        raise ValueError(f"wrong {PROFILE} socket owners: {phase}")
    result = {}
    for name, pid in owners.items():
        row = capture["owners"][name]
        if row.keys() != {"pid", "sockets"} or type(row["pid"]) is not int or row["pid"] != pid:
            raise ValueError(f"wrong {PROFILE} socket process: {phase}/{name}")
        raw = _artifact(directory, row["sockets"], f"{phase}-{name}.fds", SOCKET_FD_BYTES)
        sockets = json.loads(raw)
        if (not isinstance(sockets, list) or not 0 < len(sockets) <= MAX_FDS
                or any(not isinstance(pair, list) or len(pair) != 2 or type(pair[0]) is not int
                       or pair[0] < 0 or type(pair[1]) is not int or pair[1] <= 0 for pair in sockets)
                or any(before[0] >= after[0] for before, after in zip(sockets, sockets[1:]))):
            raise ValueError(f"invalid {PROFILE} socket descriptors: {phase}/{name}")
        result[name] = {inode for _, inode in sockets}
    return result


def _tcp_rows(directory, phase, capture, byteorder):
    raw = _artifact(directory, capture["table"], phase + ".tcp", TCP_TABLE_BYTES)
    header = raw.partition(b"\n")[0].split()
    if (not raw.endswith(b"\n") or len(header) < 4 or header[:2] != [b"sl", b"local_address"]
            or header[2] not in (b"rem_address", b"remote_address") or header[3] != b"st"):
        raise ValueError(f"incomplete Linux TCP table: {phase}")
    return tuple(tcp_rows(raw.decode("ascii"), byteorder))


def _check(checks, name, expected):
    observations = [check.get("observation") for check in checks if check["name"] == name]
    if observations != [expected]:
        raise ValueError(f"wrong original {PROFILE} observation: {name}")


def _snapshot(images, command, participant):
    before, after = (command[phase] for phase in ("ready_images", "pre_stop_images"))
    if before != after or before.get("argv") != command["argv"]:
        raise ValueError(f"unbound or changed {PROFILE} live process images: {command['name']}")
    images.require_snapshot(before, participant)


def _require_peer_tcp_case(directory, name, row, report, images):
    family, dialer = CASES[name]
    listener, = set(SIDES) - {dialer}
    host = LOOPBACK[family]
    byteorder, network = report["tcp_byteorder"], report["network"]
    runtime, uid = Path(row["runtime_root"]), row["owned_uid"]
    if (row["status"] != "passed" or row["cleanup_errors"] != [] or row["family"] != family
            or row["dialer"] != dialer or not absolute_path(row["runtime_root"])
            or runtime.parent != Path("/tmp") or not runtime.name.startswith(RUNTIME_PREFIX)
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
    checks = row["checks"]
    if (not all(check["passed"] is True for check in checks)
            or not (CHECKS | {"one-canonical-pils-identity"}) <= {check["name"] for check in checks}):
        raise ValueError(f"incomplete original {PROFILE} checks")

    configs, peers, tcp = (row[key] for key in ("configurations", "peers", "tcp_evidence"))
    if configs.keys() != set(SIDES) or peers.keys() != set(SIDES) or tcp.keys() != {
            "c-listener", "rust-listener", "circuit"}:
        raise ValueError(f"incomplete {PROFILE} configuration, peers or circuit")
    rust_config = commands[0]["argv"][6]
    if not absolute_path(rust_config) or Path(rust_config).parts[-2:] != (name, "rust.conf"):
        raise ValueError(f"wrong original {PROFILE} configuration root")
    config_dir = Path(rust_config).parent
    owner_pids = dict(zip(DAEMONS, pids))
    bound = {}
    for side, owner in LISTENERS.items():
        phase = side + "-listener"
        sockets = _sockets(directory, phase, tcp[phase], {owner: owner_pids[owner]})[owner]
        rows = _tcp_rows(directory, phase, tcp[phase], byteorder)
        candidates = [local for state, local, _, inode in rows
                      if state == "0A" and local[0] == host and local[1] and inode in sockets]
        if len(candidates) != 1:
            raise ValueError(f"missing unique original {PROFILE} listener: {side}")
        bound[side], = candidates
        _check(checks, owner + "-owns-tcp-listener",
               {"inode": owned_listener(rows, sockets, bound[side]), "address": endpoint(*bound[side])})
        port = bound[side][1] if side == "c" else 0
        expected, _ = configuration(runtime / side, family, port, rust=side == "rust")
        _configuration(directory, configs[side], side, expected)
    for service in ("rust-node", *("c-" + role for role in C_IPC_SERVICES)):
        _check(checks, service + "-owns-listener", {"pid": owner_pids[service], "uid": uid})

    peer_names, identities, hello = {}, {}, {}
    for side in SIDES:
        public, ref = peers[side]["peer"], peers[side]["hello"]
        raw = _artifact(directory, ref, None, HELLO_LIMIT)
        identity = checked_hello(raw, endpoint(*bound[side]))
        if identity is None or identity[0].decode("ascii") != public:
            raise ValueError(f"wrong original {PROFILE} signed HELLO: {side}")
        peer_names[side], identities[side], hello[side] = public, identity[1], ref
    if len(set(peer_names.values())) != 2 or bound["c"] == bound["rust"]:
        raise ValueError(f"original {PROFILE} peers must own distinct identities and listeners")

    final_export = {side: len(names) - names[::-1].index(side + "-hello-export") for side in SIDES}
    for index, command in enumerate(commands, 1):
        proc = command["name"]
        daemon, probe = proc in DAEMONS, proc in PROBES
        side = dialer if proc == "dialer-hello-import" else ("c" if proc == "pils-identity" else proc.split("-", 1)[0])
        conf = str(config_dir / configs[side]["path"])
        argv = ["-c", conf]
        expected = None
        if proc == "rust-node":
            role = "rust_node"
            root = runtime / side
            argv = ["--state-directory", str(root / "state"), "--ipc-directory", str(root / "ipc"),
                    "--config", conf, "--no-dns", "--tcp-bind", endpoint(host, 0)]
            expected = b"READY " + identities[side] + f" tcp={endpoint(*bound[side])} udp=none\nSTOPPED\n".encode("ascii")
        elif daemon:
            role, argv = proc.replace("-", "_"), [*argv, "-L", "ERROR"]
        elif proc == "pils-identity":
            role, argv = "c_pils_cli", [*argv, "-L", "ERROR", "-1"]
            expected = peer_names[side].encode("ascii") + b"\n"
        elif probe:
            other, = set(SIDES) - {side}
            role = "c_core_peer_client"
            argv.extend((peer_names[side], peer_names[other], "a" if side == "c" else "b",
                         str(runtime / side / "core-gate")))
            if side == dialer:
                argv.append("dial")
            expected = (f"READY {peer_names[side]}\nPEER {peer_names[other]} SEND_REPORTED RECEIVE_MATCHED\n"
                        .encode("ascii"))
        else:
            role = side + "_hello"
            argv.append("--import-hello" if proc == "dialer-hello-import" else "--export-hello")
        participant = report["participants"][role]
        status_fields = (command.get("stop_signal") == "SIGTERM" and "timed_out" not in command if daemon else
                         "stop_signal" not in command and ("timed_out" not in command if probe else
                                                           command.get("timed_out") is False))
        if (not absolute_path(participant["path"]) or not re.fullmatch(r"[0-9a-f]{64}", participant["sha256"])
                or command["argv"] != [participant["path"], *argv]
                or command["configuration"] != configs[side] or not status_fields
                or command["diagnostic"] is not False
                or command["one_shot"] is not (not daemon) or command["owned_process_group"] is not True
                or type(command["exit_code"]) is not int or command["exit_code"] != 0
                or any(field in command for field in ("launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                                                       "deferred_signals", "inherited_fds"))
                or not all(command[channel] == f"{index:02d}-{proc}.{channel}" for channel in ("stdout", "stderr"))
                or ("stdin" in command) != (proc == "dialer-hello-import")):
            raise ValueError(f"unbound original {PROFILE} process: {proc}")
        if images is not None and (daemon or probe):
            _snapshot(images, command, participant)
        raw = _log(directory, command, "stdout", MAX_DAEMON_LOG if daemon else HELLO_LIMIT)
        _log(directory, command, "stderr", MAX_DAEMON_LOG)
        if expected is not None and raw != expected:
            raise ValueError(f"wrong exact original {PROFILE} transcript: {proc}")
        if proc.endswith("-hello-export"):
            ref = {"path": command["stdout"], "sha256": command["stdout_sha256"]}
            final = index == final_export[side]
            observed = checked_hello(raw, endpoint(*bound[side]))
            if (final and (ref != hello[side] or observed is None)) or (not final and observed is not None):
                raise ValueError(f"wrong final original {PROFILE} HELLO export: {side}")
        elif proc == "dialer-hello-import":
            if command["stdin"] != hello[listener] or raw not in (b"HELLO imported.", b"HELLO imported.\n"):
                raise ValueError(f"wrong original {PROFILE} HELLO input")
            _check(checks, "dialer-imported-responder-hello",
                   {"source": listener, "destination": dialer, "hello": hello[listener]})

    source, target = LISTENERS[dialer], LISTENERS[listener]
    sockets = _sockets(directory, "circuit", tcp["circuit"], {actor: owner_pids[actor] for actor in (source, target)})
    rows = _tcp_rows(directory, "circuit", tcp["circuit"], byteorder)
    circuit = directed_circuit(rows, sockets[source], sockets[target], host, bound[listener])
    if (circuit is None or row["circuit"] != circuit
            or circuit["accepted_inode"] in sockets[source] or circuit["outgoing_inode"] in sockets[target]):
        raise ValueError(f"unbound original directed {PROFILE} circuit")
    _check(checks, "owned-directed-tcp-circuit", circuit)
    return frozenset(peer_names.values())


def _checked_case(directory, name, row, report, images):
    try:
        return _require_peer_tcp_case(directory, name, row, report, images)
    except (AttributeError, IndexError, KeyError, TypeError) as error:
        raise ValueError(f"malformed original {PROFILE} evidence: {name}") from error


def require_peer_tcp_case(directory, name, row, report, *, images):
    """Verify the TCP exchange and its retained process images."""
    if images is None:
        raise ValueError(f"missing retained {PROFILE} process images")
    return _checked_case(directory, name, row, report, images)


def require_live_peer_tcp_case(directory, name, row, report):
    """Verify listeners, the directed circuit and the original CORE transcripts."""
    return _checked_case(directory, name, row, report, None)
