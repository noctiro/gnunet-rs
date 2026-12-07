"""Controls for the retained mixed TCP runtime evidence; no native actors run."""

from base64 import b32encode
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import quote

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reference.daemon_compare.base32 import GNUNET_BASE32, RFC4648_BASE32
from reference.daemon_compare.identity import write_peer_config
from reference.daemon_compare.peer_tcp_contract import CASES, CHECKS, C_IPC_SERVICES, LOOPBACK, SIDES, configuration, endpoint
from reference.daemon_compare.peer_topology import PEER_CHECKS, Transport
from peer_tcp_result import DAEMONS, LISTENERS, PROBES, peer_tcp_case_refs, require_live_peer_tcp_case, require_peer_tcp_case
from retained_linux_images import RetainedLinuxImages


def peer(byte):
    return b32encode(bytes([byte]) * 32).rstrip(b"=").translate(bytes.maketrans(RFC4648_BASE32, GNUNET_BASE32)).decode("ascii")


def retain(directory, name, content):
    (directory / name).write_bytes(content)
    return {"path": name, "sha256": sha256(content).hexdigest()}


def address(host, port):
    packed = ip_address(host).packed
    return "".join(f"{int.from_bytes(packed[i:i + 4], 'little'):08X}" for i in range(0, len(packed), 4)) + f":{port:04X}"


def fixture(root, case, transport=Transport.TCP, *, capture_images=True):
    directory = root / case
    directory.mkdir()
    store = root / "runtime-images"
    if capture_images:
        store.mkdir(exist_ok=True)
    family, dialer = CASES[case]
    listener = "rust" if dialer == "c" else "c"
    host = LOOPBACK[family]
    ports = {"c": 3001, "rust": 3002}
    uid = 1000
    runtime = Path(f"/tmp/{transport.runtime_prefix}fixture-{case}")
    numbers = {side: 1 + 2 * tuple(CASES).index(case) + i for i, side in enumerate(SIDES)}
    identities = {side: peer(numbers[side]) for side in SIDES}
    participants = {}
    configs, commands, peers, evidence = {}, [], {}, {}
    expected_checks = (CHECKS if transport is Transport.TCP else
                       PEER_CHECKS | {"owned-udp-bindings", "original-udp-bindings-retained"})
    checks = {name: {"name": name, "passed": True} for name in expected_checks | {"one-canonical-pils-identity"}}
    row = dict(status="passed", cleanup_errors=[], family=family, dialer=dialer, runtime_root=str(runtime),
               owned_uid=uid, configurations=configs, peers=peers, commands=commands,
               checks=list(checks.values()))
    row[f"{transport}_evidence"] = evidence
    report = dict(network={"parent_netns": 31, "netns": 32}, participants=participants)
    report[f"{transport}_byteorder"] = "little"

    def command(name, side, role, args, stdout=b"", *, daemon=False, probe=False, stdin=None):
        serial = len(commands) + 1
        program = "/fixture/" + role
        program_bytes = role.encode("ascii")
        digest = sha256(program_bytes).hexdigest()
        participants[role] = {"path": program, "sha256": digest}
        argv = [program, *args]
        result = dict(name=name, configuration=configs[side], pid=serial + 100, exit_code=0, argv=argv,
                      diagnostic=False, owned_process_group=True, one_shot=not daemon)
        for channel, value in (("stdout", stdout), ("stderr", b"")):
            ref = retain(directory, f"{serial:02d}-{name}.{channel}", value)
            result[channel], result[channel + "_sha256"] = ref["path"], ref["sha256"]
        if daemon:
            result["stop_signal"] = "SIGTERM"
        if capture_images and (daemon or probe):
            saved = retain(store, digest, program_bytes)
            saved["path"] = "runtime-images/" + digest
            snapshot = {"argv": argv, "binary": saved, "loaded_files": {}, "mapped_files": [
                {"mapped_path": program, "artifact": saved, "device": [0, 5], "inode": 9875},
            ]}
            result.update(ready_images=snapshot, pre_stop_images=snapshot)
        if not (daemon or probe):
            result["timed_out"] = False
        if stdin is not None:
            result["stdin"] = stdin
        commands.append(result)
        return result

    for side in SIDES:
        node_root = runtime / side
        values, sockets = configuration(node_root, family, ports[side] if side == "c" else 0, rust=side == "rust",
                                        transport=transport, auxiliary_v4=3003)
        config = directory / (side + ".conf")
        write_peer_config(config, node_root, node_root / "state" / "peer.key", sockets, values)
        configs[side] = {"path": config.name, "sha256": sha256(config.read_bytes()).hexdigest()}

    conf_path = {side: str(directory / configs[side]["path"]) for side in SIDES}
    for name in DAEMONS:
        side = name.split("-", 1)[0]
        if name == "rust-node":
            args = ["--state-directory", str(runtime / side / "state"), "--ipc-directory", str(runtime / side / "ipc"),
                    "--config", conf_path[side], "--no-dns", transport.rust_bind_flag(family), endpoint(host, 0)]
            listen = endpoint(host, ports[side])
            binds = f"tcp={listen} udp=none" if transport is Transport.TCP else f"tcp=none udp={listen}"
            stdout = (f"READY {bytes([numbers[side]] * 32).hex()} {binds}\n"
                      "STOPPED\n").encode("ascii")
        else:
            args, stdout = ["-c", conf_path[side], "-L", "ERROR"], b""
        result = command(name, side, name.replace("-", "_"), args, stdout, daemon=True)
        if name == LISTENERS["c"]:
            result["exit_code"] = transport.c_stop_status
        if name == "rust-node" or name[2:] in C_IPC_SERVICES:
            checks[name + "-owns-listener"]["observation"] = {"pid": result["pid"], "uid": uid}

    command("pils-identity", "c", "c_pils_cli", ["-c", conf_path["c"], "-L", "ERROR", "-1"],
            (identities["c"] + "\n").encode("ascii"))
    for side in SIDES:
        hello = (f"gnunet://hello/{identities[side]}/{'0' * 103}/1700000000"
                 f"?{transport}={quote(endpoint(host, ports[side]))}\n").encode("ascii")
        result = command(side + "-hello-export", side, side + "_hello", ["-c", conf_path[side], "--export-hello"], hello)
        peers[side] = {"peer": identities[side], "hello": {"path": result["stdout"], "sha256": result["stdout_sha256"]}}
    for side, name in zip(SIDES, PROBES):
        other = "c" if side == "rust" else "rust"
        args = ["-c", conf_path[side], identities[side], identities[other], "a" if side == "c" else "b",
                str(runtime / side / "core-gate")]
        if side == dialer:
            args.append("dial")
        command(name, side, "c_core_peer_client", args,
                f"READY {identities[side]}\nPEER {identities[other]} SEND_REPORTED RECEIVE_MATCHED\n".encode("ascii"), probe=True)
    command("dialer-hello-import", dialer, dialer + "_hello", ["-c", conf_path[dialer], "--import-hello"],
            b"HELLO imported.\n", stdin=peers[listener]["hello"])
    checks["dialer-imported-responder-hello"]["observation"] = {
        "source": listener, "destination": dialer, "hello": peers[listener]["hello"],
    }

    def wire(state, source, target, inode):
        return f"  0: {source} {target} {state} 0:0 0:0 0 1000 0 {inode} 0\n".encode("ascii")

    def table(name, data):
        return retain(directory, f"{name}.{transport}", b"  sl  local_address rem_address   st\n" + data)

    def sockets(phase, data, **owners):
        capture = evidence[phase] = {"table": table(phase, data), "owners": {}}
        for owner, inodes in owners.items():
            pid = next(row["pid"] for row in commands if row["name"] == owner)
            raw = json.dumps(list(enumerate(inodes, 3))).encode("ascii")
            capture["owners"][owner] = {"pid": pid, "sockets": retain(directory, f"{phase}-{owner}.fds", raw)}

    unspecified = address("::" if family == 6 else "0.0.0.0", 0)
    if transport is Transport.UDP:
        inodes = dict(zip(SIDES, (101, 102), strict=True))
        data = b"".join(wire("07", address(host, ports[side]), unspecified, inodes[side]) for side in SIDES)
        for key, name in (("ready", "ready"), ("after_exchange", "after-exchange")):
            evidence[key] = {"table": table(name, data)} | {
                sweep: {side: retain(directory, f"{name}-{side}-{sweep}.fds", f"[[3,{inodes[side]}]]".encode("ascii"))
                        for side in SIDES}
                for sweep in ("before", "after")}
        bindings = {side: {"pid": next(cmd["pid"] for cmd in commands if cmd["name"] == LISTENERS[side]),
                           "inode": inodes[side], "address": endpoint(host, ports[side])} for side in SIDES}
        for name in ("owned-udp-bindings", "original-udp-bindings-retained"):
            checks[name]["observation"] = bindings
        row["udp_bindings"] = bindings
        return directory, row, report

    for i, side in enumerate(SIDES, 101):
        owner = LISTENERS[side]
        sockets(side + "-listener", wire("0A", address(host, ports[side]), unspecified, i),
                **{owner: [i]})
        checks[owner + "-owns-tcp-listener"]["observation"] = {"inode": i, "address": endpoint(host, ports[side])}
    source, target = address(host, 40000), address(host, ports[listener])
    sockets("circuit", wire("01", source, target, 103) + wire("01", target, source, 104),
            **{LISTENERS[dialer]: [103], LISTENERS[listener]: [104]})
    row["circuit"] = {"source": endpoint(host, 40000), "destination": endpoint(host, ports[listener]),
                      "outgoing_inode": 103, "accepted_inode": 104}
    checks["owned-directed-tcp-circuit"]["observation"] = row["circuit"]
    return directory, row, report


class RetainedPeerTcp(unittest.TestCase):
    def test_replay_all_four_directions_and_families(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for case in CASES:
                with self.subTest(case=case):
                    directory, row, report = fixture(root, case)
                    self.assertEqual(require_peer_tcp_case(directory, case, row, report, images=RetainedLinuxImages(root)),
                                     {item["peer"] for item in row["peers"].values()})
                    self.assertEqual({ref["path"] for ref in peer_tcp_case_refs(row)}, {file.name for file in directory.iterdir()})

    def test_live_case_requires_the_original_peer_circuit_without_retained_images(self):
        case = "ipv6-rust-dials"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory, row, report = fixture(root, case, capture_images=False)
            self.assertEqual(require_live_peer_tcp_case(directory, case, row, report),
                             {item["peer"] for item in row["peers"].values()})
            with self.assertRaisesRegex(ValueError, "malformed original .* evidence"):
                require_peer_tcp_case(directory, case, row, report, images=RetainedLinuxImages(root))
            row["tcp_evidence"]["circuit"]["owners"]["rust-node"]["pid"] += 1
            with self.assertRaisesRegex(ValueError, "mixed TCP peer"):
                require_live_peer_tcp_case(directory, case, row, report)

    def test_refuses_passing_flags_with_wrong_transcript_or_circuit(self):
        case = "ipv6-rust-dials"
        for rejected in ("CORE receive", "live owner", "socket descriptor", "HELLO input", "IPC owner"):
            with self.subTest(rejected=rejected), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                directory, row, report = fixture(root, case)
                if rejected == "CORE receive":
                    command = next(command for command in row["commands"] if command["name"] == "c-core-probe")
                    command["stdout_sha256"] = retain(directory, command["stdout"], b"READY only\n")["sha256"]
                elif rejected in ("live owner", "socket descriptor"):
                    proof = row["tcp_evidence"]["circuit"]["owners"]["rust-node"]
                    if rejected == "live owner":
                        proof["pid"] += 33
                    else:
                        proof["sockets"] = retain(directory, proof["sockets"]["path"], b"[[3,104]]")
                elif rejected == "HELLO input":
                    row["commands"][-1]["stdin"] = row["peers"]["rust"]["hello"]
                else:
                    next(check for check in row["checks"] if check["name"] == "c-core-owns-listener")["observation"]["pid"] += 1
                with self.assertRaisesRegex(ValueError, "mixed TCP peer"):
                    require_peer_tcp_case(directory, case, row, report, images=RetainedLinuxImages(root))


if __name__ == "__main__":
    unittest.main()
