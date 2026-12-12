"""Check CI selection of independently built daemon participants."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import daemon_suite
import rust_evidence
from fs_scan_result import require_fs_scan_result
from reference.layout import FS_LIBRARY, LIBEXEC, UTIL_LIBRARY
from reference.daemon_compare.fs_scan_contract import (
    DEPTH_CASE, DEPTH_DIRECTORY_COUNT, DEPTH_INPUT, DEPTH_WIRE, HELPER, SCAN_CASES, scan_arguments, scan_stdout,
)
from reference.daemon_compare import gns_dht_wire
from reference.daemon_compare.configuration import configuration_bytes
from reference.daemon_compare.gns_delegation_contract import PROFILE as GNS_DELEGATION
from reference.daemon_compare.gns_local_contract import (
    PROFILE as GNS_LOCAL, ZONE, local_configuration_sections,
)
from reference.daemon_compare.gns_peer_contract import LABEL, PRIVATE_ADDRESS, PUBLIC_ADDRESS, WITNESS_FILENAME
from reference.daemon_compare.nat_contract import FIXTURES as NAT_REGISTRATIONS, IPV6_PROFILE as NAT_IPV6
from reference.daemon_compare.peer_tcp_contract import PROFILE as PEER_TCP
from reference.daemon_compare.peer_topology import Transport
from reference.daemon_compare.nat_test_contract import (
    CLIENT, KNOWN_EXIT_BLOCKER_SOURCES, LOOPBACK, NAT_CASES, NAT_EXIT_BLOCKER, REGISTRATION,
    REQUIRED_CHECKS, RUNTIME_PREFIX, SECTION, SERVER, SUCCESS_LINE, configuration as nat_test_configuration,
)
from reference.daemon_compare.profiles import (
    DHT_PEERS, DHT_SQLITE_CASES, DIRECTIONS, GNS_PEER_CASES,
)
from test_dht_peer_result import direct_peer_fixture
from test_dht_sqlite_result import sqlite_fixtures
from test_gns_delegation_result import delegation_fixture
from test_nat_result import nat_fixture
from test_peer_tcp_result import fixture as peer_tcp_fixture


PEER_UDP = Transport.UDP.profile


def comparison_inputs(root, *, missing=(), statistics="statistics"):
    targets = {target for profile in daemon_suite.PROFILES for target in daemon_suite.roles(profile).values()}
    features = {"pils-client": ("local-key",), "gnunet-publish": ("fs",), "gnunet-identity": ("identity",),
                "gnunet-namestore": ("namestore",)}
    owners = {t: [daemon_suite.Owner(t.name + "-pkg", root / t.name / "Cargo.toml",
                                    features.get(t.name, ()))] for t in targets}
    args = SimpleNamespace(origin="pinned", reference=root / "build.json", rust_statistics=statistics,
                           rust_statistics_client=root / "watch client" / "gnunet-statistics",
                           rust_statistics_watch_build=root / "watch-build" / "C-to-Rust" / "build-result.json",
                           output=root / "observations", build_logs=root / "logs", target_dir=root / "target",
                           campaign=False, profiles=None,
                           reviewed_builds=[], qualify_gns_local=False, retain_evidence=False)
    args.build_logs.mkdir()
    binaries = root / "unusual build directory"
    binaries.mkdir()
    for target, (package,) in owners.items():
        if target.name in missing:
            continue
        executable = binaries / target.name
        executable.touch(mode=0o700)
        row = {"reason": "compiler-artifact", "profile": {"test": False}, "target": {"name": target.name, "kind": [target.kind]},
               "manifest_path": str(package.manifest), "executable": str(executable)}
        target.log(args.build_logs).write_text(json.dumps(row) + '\n{"reason":"build-finished","success":true}\n')
    return args, owners


def retained_config(directory, role, contents):
    filename = role + ".conf"
    (directory / filename).write_bytes(contents)
    return {"path": filename, "sha256": hashlib.sha256(contents).hexdigest()}


def gns_wire_fixture(*, republish=False):
    fixture = daemon_suite.ROOT / "crates/gnunet-gnscrypto/tests/fixtures"
    payload = (fixture / "edkey_ascii-block.bin").read_bytes()
    block = gns_dht_wire.block(payload)
    key, expires, rid = block.key, block.expiration, b"request!"

    def event(role, connection, direction, kind, fields, body=b""):
        wire = struct.pack("!HH", 4 + len(fields) + len(body), kind) + fields + body
        return [role, connection, direction, wire.hex()]

    def get(connection):
        return event("cold", connection, "REQUEST", gns_dht_wire.GET, struct.pack("!III64s8s", 1, 10, 11, key, rid))

    def monitor_get(role, hops):
        return event(role, 1, "REPLY", gns_dht_wire.MONITOR_GET, struct.pack("!IIIII64s", 1, 11, hops, 10, 0, key))

    events = [
        event("source", 1, "REQUEST", gns_dht_wire.PUT, struct.pack("!IIIQ64s", 11, 1, 5, expires, key), payload),
        event("warm", 1, "REPLY", gns_dht_wire.MONITOR_PUT,
              struct.pack("!IIIIIQ64s", 1, 11, 1, 5, 0, expires, key), payload),
        ["begin", "ISOLATED"], get(2), monitor_get("cold", 0),
        ["begin", "CONNECTED"], get(3), monitor_get("cold", 0),
        event("source", 2, "REPLY", gns_dht_wire.MONITOR_GET, struct.pack("!IIIII64s", 1, 11, 1, 10, 0, key)),
        event("cold", 1, "REPLY", gns_dht_wire.MONITOR_RESULT,
              struct.pack("!IIIIIQ64s", 11, 0, 1, 0, 0, expires, key), payload),
        event("cold", 3, "REPLY", gns_dht_wire.RESULT,
              struct.pack("!IIIII8sQ64s", 11, 0, 0, 0, 0, rid, expires, key), payload),
    ]
    if republish:
        earlier = payload[:104] + struct.pack("!Q", expires - 1) + payload[112:]
        events[:0] = [
            event("source", 1, "REQUEST", gns_dht_wire.PUT, struct.pack("!IIIQ64s", 11, 1, 5, expires - 1, key), earlier),
            event("warm", 1, "REPLY", gns_dht_wire.MONITOR_PUT,
                  struct.pack("!IIIIIQ64s", 1, 11, 1, 5, 0, expires - 1, key), earlier),
        ]
    return events, block


def gns_peer_fixture(output, cases, *, attributed=False):
    sides = {"c": (b"A" * 52, 6666), "rust": (b"B" * 52, 6667)}
    from reference.daemon_compare.dht_contract import TEST_MONITOR_ARGS, get_arguments
    from reference.daemon_compare.gns_peer_contract import (
        DHT_MONITOR_ARGS, IMPORT_FILENAME, NODE_DEPENDENCIES, daemon_roles, import_bytes,
    )

    roles = ("client", "dht", "dht_hello", "dht_monitor", "identity_cli", "service", "zonemaster",
             "arm", "identity_service", "namestore", "namestore_cli", *NODE_DEPENDENCIES)
    participants = {f"{side}_{role}": {"path": str(output / f"{side}-{role}"),
                                       "sha256": hashlib.sha256(f"{side}-{role}".encode()).hexdigest()}
                    for side in sides for role in roles}
    participants["c_dht_get"] = {"path": str(output / "c-dht_get"),
                                 "sha256": hashlib.sha256(b"c-dht_get").hexdigest()}
    if attributed:
        store = output / "runtime-images"
        store.mkdir()
        for key, actor in participants.items():
            (store / actor["sha256"]).write_bytes(key.replace("_", "-", 1).encode())
        interpreter = b"original interpreter"
        digest = hashlib.sha256(interpreter).hexdigest()
        (store / digest).write_bytes(interpreter)
        loader = {"path": "runtime-images/" + digest, "sha256": digest}
    public, private = (f"{address}\n".encode() for address in (PUBLIC_ADDRESS, PRIVATE_ADDRESS))
    authority = "E" * 58
    for case, publisher in GNS_PEER_CASES.items():
        events, block = gns_wire_fixture(republish=publisher == "c")
        row = cases[case]
        directory = output / case
        directory.mkdir()
        requester, = sides.keys() - {publisher}
        row.update(publisher=publisher, requester=requester, runtime_root="/tmp/gn-gnsp-fixture",
                   owned_runtime_removed=True, commands=[], peer_hellos={})
        observations = {check["name"]: check for check in row["checks"]}
        observations["peer-put-observed"]["observation"] = {"hops": 1}
        observations["peer-source-remote-get"]["observation"] = {"hops": 1}
        observations["peer-remote-exact-block"]["observation"] = {
            "query": block.key.hex(), "sha256": block.digest.hex(),
        }
        configs = {}
        for side, (_, port) in sides.items():
            (directory / side).mkdir()
            runtime = Path(row["runtime_root"]) / side
            settings = local_configuration_sections(runtime, c_service=side == "c", rust_helper="unused")
            service = settings["service"]
            service["dhtu-ip"]["UDP_PORT"] = port
            relay = service | {"dht": service["dht"] | {"UNIXPATH": runtime / "dht-relay.sock"}}
            for name, sections in (("service", service), ("arm", settings["arm"]),
                                   ("dht-client", relay), ("public-resolver", relay | {
                "namecache": service["namecache"] | {"DISABLE": "YES"},
            })):
                config = retained_config(directory / side, name, configuration_bytes(sections))
                config["path"] = side + "/" + config["path"]
                configs[side, name] = config

        def command(name, side, role, args=(), *, configuration="service", content=b"", exit_code=0, daemon=False):
            index = len(row["commands"]) + 1
            filename = f"{index:02d}-{name}.stdout"
            (directory / filename).write_bytes(content)
            config = configs[side, configuration]
            argv = [participants[f"{side}_{role}"]["path"], "-c", str(directory / config["path"]), "-L", "ERROR", *args]
            process = {"name": name, "argv": argv, "configuration": config, "pid": 100 + index,
                       "one_shot": not daemon, "owned_process_group": True, "diagnostic": False, "exit_code": exit_code,
                       "stdout": filename, "stdout_sha256": hashlib.sha256(content).hexdigest()}
            if daemon:
                process["stop_signal"] = "SIGTERM"
                check = observations.get(f"{name}-owns-listener")
                if check is not None:
                    check["observation"] = {"pid": process["pid"], "uid": 1000}
            else:
                process["timed_out"] = False
            if attributed:
                stderr = f"{index:02d}-{name}.stderr"
                (directory / stderr).write_bytes(b"")
                process.update(stderr=stderr, stderr_sha256=hashlib.sha256(b"").hexdigest())
                digest = participants[f"{side}_{role}"]["sha256"]
                binary = {"path": "runtime-images/" + digest, "sha256": digest}
                images = {"binary": binary, "argv": argv, "loaded_files": {loader["path"]: loader["sha256"]},
                          "mapped_files": [
                              {"mapped_path": argv[0], "artifact": binary, "device": [0, 1], "inode": 1},
                              {"mapped_path": "/lib/example.so", "artifact": loader, "device": [0, 1], "inode": 2},
                          ]}
                if daemon:
                    process.update(ready_images=images, pre_stop_images=images)
                else:
                    process["supervisor_pid"] = 1000 + process["pid"]
                    process["exec_trace"] = {"pid": process["pid"], "program": argv[0], "exit_code": exit_code,
                                             "images": {"executed": images, "exiting": images}}
            row["commands"].append(process)
            return filename

        def monitor(name, side):
            command(name, side, "dht_monitor", DHT_MONITOR_ARGS, configuration="dht-client", daemon=True)

        def connect(phase, offer):
            replies = {}
            for side in ("rust", "c"):
                identity, port = sides[side]
                endpoint = f"?ip+udp=127.0.0.1%3A{port}".encode() if side == "rust" else b""
                url = b"gnunet://hello/" + identity + b"/" + b"C" * 103 + b"/123" + endpoint
                name = f"{offer}-{side}-hello" if attributed else "hello"
                replies[side] = command(name, side, "dht_hello", content=url + b"\n")
                if side == "rust":
                    rust_url = url.decode()
            command(offer, "c", "dht_hello", [rust_url])
            row["peer_hellos"][phase] = replies
            marker = ("1" if phase == "warm" else "2") * 102 + "0"
            command(offer + "-route-monitor", "rust", "dht_monitor", TEST_MONITOR_ARGS, daemon=True)
            command(offer + "-route-get", "c", "dht_get", get_arguments(marker))

        def lookup(name, side, zone, duration, answer, exit_code=0):
            if side == "c":
                answer = b"|\rResolving... " + (answer if exit_code == 0 else b"\nResolution cancelled after 2000 ms\n")
            command(name, side, "client", ["--raw", "-T", duration, "-u", f"{LABEL}.{zone}", "-t", "ANY"],
                    content=answer, exit_code=exit_code)

        if attributed:
            row["linux_image_capture"] = {"status": "matched", "matched": daemon_roles(publisher),
                                          "unobserved_one_shot": []}
            for side in sides:
                for role in ("arm", *NODE_DEPENDENCIES):
                    command(f"{side}-{role}", side, role, configuration="arm" if role == "arm" else "service",
                            daemon=True)
            command("source-identity", publisher, "identity_service", daemon=True)
            command("source-namestore", publisher, "namestore", daemon=True)
        command("source-dht", publisher, "dht", daemon=True)
        command("peer-create-zone", publisher, "identity_cli", ["-C", ZONE])
        command("peer-get-zone", publisher, "identity_cli", ["-d", "-e", ZONE, "-q"], content=(authority + "\n").encode())
        command("peer-import", publisher, "namestore_cli", ["--from-stdin", "--batch-size", "1"])
        (directory / IMPORT_FILENAME).write_bytes(import_bytes())
        row["commands"][-1]["stdin"] = {"path": IMPORT_FILENAME, "sha256": hashlib.sha256(import_bytes()).hexdigest()}
        monitor("source-monitor", publisher)
        command("requester-dht", requester, "dht", daemon=True)
        monitor("warm-requester-monitor", requester)
        connect("warm", "peer-offer")
        command("source-publisher", publisher, "zonemaster", configuration="dht-client", daemon=True)
        command("source-gns", publisher, "service", daemon=True)
        lookup("peer-source-local", publisher, ZONE, "3 s", private + public)
        command("requester-dht-restarted", requester, "dht", daemon=True)
        command("requester-gns", requester, "service", configuration="public-resolver", daemon=True)
        monitor("cold-requester-monitor", requester)
        lookup("peer-isolated", requester, authority, "2 s", b"", exit_code=3)
        connect("restarted", "peer-reoffer")
        lookup("peer-remote", requester, authority, "12 s", public)
        row["owned_uid"] = 1000
        by_name = {command["name"]: command["pid"] for command in row["commands"]}
        sockets = {
            ("source", 1): ("source-publisher", "source-dht"),
            ("source", 2): ("source-monitor", "source-dht"),
            ("warm", 1): ("warm-requester-monitor", "requester-dht"),
            ("cold", 1): ("cold-requester-monitor", "requester-dht-restarted"),
            ("cold", 2): ("requester-gns", "requester-dht-restarted"),
            ("cold", 3): ("requester-gns", "requester-dht-restarted"),
        }
        with_peers = []
        for event in events:
            if actors := sockets.pop(tuple(event[:2]), None):
                with_peers.append(["open", *event[:2], *([by_name[name], 1000, 1000] for name in actors)])
            with_peers.append(event)
        witness = {"schema": 2, "events": with_peers}
        wire = json.dumps(witness).encode()
        (directory / WITNESS_FILENAME).write_bytes(wire)
        row["peer_witness"] = {"path": WITNESS_FILENAME, "sha256": hashlib.sha256(wire).hexdigest()}
    return participants


def fs_scanner_fixture(output, row, build_kind, *, retain_images=True):
    def retain(directory, name, contents):
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return {"path": str(name), "sha256": hashlib.sha256(contents).hexdigest()}

    def record(directory, name, value):
        return retain(directory, name, json.dumps(value).encode())

    program = "fs_directory_scanner"
    caller_content = b"official API probe"
    caller = retain(output, Path("c-probe") / program, caller_content)
    caller["path"] = str(output.resolve() / caller["path"])
    directory = output / "C-to-Rust"
    runtime = directory.resolve() / "gn-fs-scan-fixture"
    helper = str(runtime / "install" / LIBEXEC / HELPER)
    helper_bytes = b"Rust publication helper"
    rust = {"path": str(output.resolve() / HELPER), "sha256": hashlib.sha256(helper_bytes).hexdigest()}
    prefix = output.resolve() / "official-prefix"
    build = {"kind": build_kind, "prefix": str(prefix), "source_unchanged": True, "status": "passed"}
    linker_inputs, linked = {}, {}
    for owner, family in ((build.setdefault(program, {}).setdefault("libraries", []), FS_LIBRARY),
                          (build.setdefault("libraries", []), UTIL_LIBRARY)):
        name = family[1] + ".so"
        alias, path = prefix / "lib" / name, prefix / "lib" / (name + ".1.0.0")
        content = family[1].encode()
        digest = hashlib.sha256(content).hexdigest()
        owner.extend({"path": str(key), "sha256": digest, "symlink": key == alias} for key in (alias, path))
        linker_inputs[str(alias)] = digest
        linked[str(path)] = content
    reference = record(output, "reference-build.json", build)
    probe = record(output, "c-probe/build-result.json", dict(kind="local-fs-directory-scanner-build",
                   status="passed", inputs=linker_inputs, reference_receipt=reference, executable=caller))
    row.update(installed_helper_sha256=rust["sha256"], process_observations={}, commands=[])

    def command(case, argv, content, exit_code=0):
        stdout = retain(directory, case + ".stdout", content)
        row["commands"].append(dict(name=case, argv=argv, pid=9, exit_code=exit_code, timed_out=False,
                                    owned_process_group=True, one_shot=True, diagnostic=False,
                                    stdout=stdout["path"], stdout_sha256=stdout["sha256"]))

    for case, (_, _, _, metadata) in SCAN_CASES.items():
        images = directory / (case + "-images")
        native = metadata == "native"
        input_path = runtime / {"single": "publication.html", "metadata": "publication.html",
                                "empty": "empty", "tree": "tree", DEPTH_CASE: DEPTH_INPUT}[case]
        caller_args = [caller["path"], case, *scan_arguments(case, input_path)]
        helper_args = [HELPER, str(input_path), *([] if native else ["-"])]

        def observe(mapped_path, content, libraries, argv=None):
            maps = []
            for index, (path, data) in enumerate({mapped_path: content, **libraries}.items(), 1):
                digest = hashlib.sha256(data).hexdigest()
                ref = retain(images, Path("runtime-images") / digest, data) if retain_images else {"sha256": digest}
                maps.append(dict(mapped_path=path, artifact=ref, inode=index, device=[1, 2]))
            epoch = dict(binary=maps[0]["artifact"], mapped_files=maps,
                         loaded_files={item["artifact"].get("path", item["mapped_path"]): item["artifact"]["sha256"]
                                       for item in maps[1:]})
            if argv is not None:
                epoch["argv"] = argv
            return epoch

        helper_exit = -signal.SIGTERM if native else (2 if case == DEPTH_CASE else 0)
        trace = {"schema": 1,
                 "caller": dict(pid=10, exit_code=0, program=caller["path"], images={
                     "executed": observe(caller["path"], caller_content, {}, caller_args),
                     **{phase: observe(caller["path"], caller_content, linked)
                        for phase in ("launching_helper", "exiting")},
                 }),
                 "helper": dict(pid=11, exit_code=helper_exit, program=helper, images={
                     "executed": observe(helper, helper_bytes, {}, helper_args),
                     "exiting": observe(helper, helper_bytes, {}),
                 }),
                 "sigterm": [{"pid": 11, "sender_pid": 10}] if native else []}
        row["process_observations"][case] = record(directory, Path(images.name) / "processes.json", trace)
        mode = [] if retain_images else ["--observe-only"]
        command(case, ["python3", "-B", "-E", "linux_exec_trace.py", *mode, "--output", str(images.resolve()),
                       "--helper", helper, "--", *caller_args], scan_stdout(case))

    depth_input = runtime / DEPTH_INPUT
    wire = bytearray()
    for level in range(DEPTH_DIRECTORY_COUNT):
        payload = os.fsencode(depth_input.joinpath(*(["d"] * level))) + b"\0"
        wire.extend(struct.pack("!HH", 4 + len(payload), 421) + payload)
    wire.extend(b"\x00\x04\x01\xa6")
    command(DEPTH_WIRE, [helper, str(depth_input), "-"], wire, exit_code=2)
    return {"participants": {"c_probe": caller, "rust_helper": rust}, "c_probe_build": probe,
            "reference_receipt_sha256": reference["sha256"]}


def nat_auto_fixture(directory, case, row):
    directory.mkdir()
    disabled = b"[nat]\nENABLE_UPNP = NO\n[other]\nunchanged = value\n"
    enabled = disabled.replace(b"NO", b"YES")
    initial = disabled if case == "C-to-Rust" else enabled
    snapshots = row["configurations"] = {
        "service": retained_config(directory, "service", b"[nat-auto]\nPORT = 0\n"),
        "client_initial": retained_config(directory, "client_initial", initial),
    }
    if case == "C-to-Rust":
        row["client_route"] = "explicit-nat-section"
        snapshots["client_upnp_enabled"] = retained_config(directory, "client_upnp_enabled", enabled)
        unchanged = dict(proposal_printed=False, configuration_changed=False,
                         configuration_replaced=False, timestamps_changed=False)
        row["publication_observations"] = {"preview": unchanged, "publish": unchanged | {"publication": "not-published"}}
    else:
        row["client_route"] = "nat-auto-section"
        snapshots["client_written"] = retained_config(directory, "client_written", disabled)


def nat_test_fixture(output, cases, build_kind, *, blocked):
    participants = {name: {"path": str(output / name), "sha256": hashlib.sha256(name.encode()).hexdigest()}
                    for name in ("c_client", "c_service", "rust_client", "rust_service", "rust_nat")}
    source, identity = KNOWN_EXIT_BLOCKER_SOURCES[build_kind]
    for index, (case, row) in enumerate(cases.items()):
        direction, protocol = NAT_CASES[case]
        c_client = direction == "C-to-Rust"
        case_blocked = c_client and blocked
        folder = output / case
        folder.mkdir()
        runtime = Path("/tmp") / f"{RUNTIME_PREFIX}fixture{index}"
        port, uid = 47152, 1000
        config = retained_config(folder, "nat-test", nat_test_configuration(runtime, port))
        row.update(direction=direction, protocol=protocol, target=f"{LOOPBACK}:{port}", configuration=config,
                   owned_runtime=str(runtime), owned_uid=uid)
        names = REQUIRED_CHECKS | {f"{CLIENT}-reaped" if case_blocked else f"{CLIENT}-exit"}
        if c_client:
            names.add("single-challenge-result")
            row["client_outcome"] = {"challenge_callback": True, "natural_exit": "timeout" if case_blocked else 0}
        if case_blocked:
            row.update(status="blocked", blocker=NAT_EXIT_BLOCKER)
        checks = {name: {"name": name, "passed": True} for name in sorted(names)}
        if c_client:
            checks["challenge-received"]["observation"] = {"actual_line": SUCCESS_LINE + "\r", "expected": SUCCESS_LINE}
        transcript = (SUCCESS_LINE + ("\r\n" if c_client else "\n")).encode("ascii")
        stdout = "03-nat-test-client.stdout"
        (folder / stdout).write_bytes(transcript)
        commands = []
        for pid, name, role in (
            (2, REGISTRATION, "rust_nat"),
            (3, SERVER, "rust_service" if c_client else "c_service"),
            (4, CLIENT, "c_client" if c_client else "rust_client"),
        ):
            argv = [participants[role]["path"], "-c", str(folder / config["path"]), "-L",
                    "INFO" if name == CLIENT and c_client else "ERROR"]
            command = dict(name=name, argv=argv, pid=pid, diagnostic=False, configuration=config,
                           one_shot=name == CLIENT, owned_process_group=True, exit_code=0)
            if name == CLIENT:
                argv.extend(["--section", SECTION, f"--{protocol}"])
                command.update(stdout=stdout, stdout_sha256=hashlib.sha256(transcript).hexdigest(),
                               timed_out=case_blocked, exit_code=-signal.SIGTERM if case_blocked else 0)
            else:
                command["stop_signal"] = "SIGTERM"
                checks[f"{name}-owns-listener"]["observation"] = {"pid": pid, "uid": uid}
            commands.append(command)
        row.update(commands=commands, checks=list(checks.values()))
    return {"upstream": {source: identity}, "participants": participants}


def runner_report(argv, *, code=0, nat_test_blocked=False, **observation):
    output = argv[argv.index("--output") + 1].resolve()
    output.mkdir(parents=True)
    profile, origin = output.parent.name, output.name
    contract = daemon_suite.PROFILES[profile]
    def observed(case, participant="local"):
        names = contract.checks[case, participant] if contract.checks else {"fixture"}
        return {"cleanup_errors": [], "checks": [{"name": name, "passed": True} for name in sorted(names)]}

    cases = {case: {"status": "passed", **observed(case)} for case in contract.cases if case != DHT_PEERS}
    build_kind = daemon_suite.BUILD_ORIGINS[origin]
    details = {}
    if profile == "resolver":
        cases = {case: {"status": "passed", "profiles": {name: cases[case] for name in ("forward-hosts", "reverse-ptr")}}
                 for case in contract.cases}
    elif profile == "dht":
        cases[DHT_PEERS] = {"status": "passed", "nodes": {peer: {} for peer in ("c", "rust")}}
        details["participants"] = sqlite_fixtures(output, cases)
        direct_peer_fixture(output, cases[DHT_PEERS], details["participants"])
        details["network"] = {"parent_netns": 123, "netns": 456}
    elif profile == "gns":
        details["participants"] = gns_peer_fixture(output, cases, attributed="--capture-peer-linux-images" in argv)
        details["network"] = {"parent_netns": 123, "netns": 456}
    elif profile == GNS_DELEGATION:
        details = delegation_fixture(output, cases)
    elif profile == "nat_auto":
        for case, data in cases.items():
            nat_auto_fixture(output / case, case, data)
    elif profile in NAT_REGISTRATIONS and not code:
        details = nat_fixture(output, cases, origin, profile=profile)
    elif profile == "nat_test":
        details = nat_test_fixture(output, cases, build_kind, blocked=nat_test_blocked)
        if nat_test_blocked:
            details.update(status="blocked", blockers=[NAT_EXIT_BLOCKER])
    elif profile == "fs_directory_scanner":
        details = fs_scanner_fixture(output, cases["C-to-Rust"], build_kind, retain_images="--observe-exec" not in argv)
    elif profile in {PEER_TCP, PEER_UDP}:
        transport = Transport(profile.removeprefix("peer_"))
        for case in cases:
            _, cases[case], case_details = peer_tcp_fixture(output, case, transport)
            details.update(case_details)
    if profile in {"dht", "gns", GNS_DELEGATION, PEER_TCP, PEER_UDP}:
        details["upstream"] = {"test_checkout": "test_revision"}
        manifest = {"kind": build_kind, "status": "passed", "source_unchanged": True,
                    "upstream": details["upstream"]}
        raw = json.dumps(manifest).encode("ascii")
        (output / "reference-build.json").write_bytes(raw)
        details["reference_receipt_sha256"] = hashlib.sha256(raw).hexdigest()
    report = {"schema": 1, "kind": contract.kind, "reference_profile": contract.reference_profile or profile,
              "reference_build_kind": build_kind, contract.group: cases,
              "status": "failed" if code else "passed", "from_runner": True} | details | observation
    (output / "result.json").write_text(json.dumps(report))
    return SimpleNamespace(returncode=code)


class DaemonSuite(unittest.TestCase):
    def test_c_build_switches_cover_comparisons_without_unrelated_actors(self):
        options = subprocess.check_output(
            [sys.executable, "-B", daemon_suite.__file__, "reference-options"],
            text=True,
        ).split()
        self.assertIn("--with-resolver", options)
        self.assertIn("--with-pils", options)
        self.assertEqual(options.count("--with-gns"), 1)
        self.assertNotIn("--with-all", options)
        self.assertNotIn("--with-peer-quic", options)
        self.assertNotIn("--with-fs-download-benchmark", options)

    def test_peer_tcp_requires_receive_observations_at_both_probe_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory).resolve())
            args.profiles = [PEER_TCP]

            def missing_receive(argv):
                result = runner_report(argv)
                report = args.output / PEER_TCP / args.origin / "result.json"
                raw = json.loads(report.read_bytes())
                checks = raw["cases"]["ipv6-rust-dials"]["checks"]
                checks[:] = [check for check in checks if check["name"] != "c-core-probe-exchange"]
                report.write_text(json.dumps(raw))
                return result

            with patch.object(daemon_suite.subprocess, "run", side_effect=missing_receive) as invoked:
                with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
                    self.assertEqual(daemon_suite.compare(args, owners), 1)
            self.assertIn("c-core-probe-exchange", diagnostics.getvalue())
            output = args.output / PEER_TCP / args.origin
            result = json.loads((output / "result.json").read_bytes())
            self.assertEqual(result["status"], "failed")
            self.assertIn("c-core-probe-exchange", result["failure"])
            self.assertEqual(json.loads((output / "runner-result.json").read_bytes())["status"], "passed")
            (argv,), _ = invoked.call_args
            self.assertEqual(argv[1:3], [Path(daemon_suite.__file__).with_name("with-private-network.sh"), PEER_TCP])
            for flag, binary in (("--rust-node", "gnunet-node"), ("--rust-hello", "gnunet-hello")):
                self.assertEqual(argv[argv.index(flag) + 1].name, binary)
                self.assertEqual(argv[argv.index(flag + "-build-log") + 1].name, f"bin-{binary}.jsonl")

    def test_udp_peer_uses_the_existing_rust_actors_and_checks_both_dialers_per_family(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory).resolve())
            args.profiles = [PEER_TCP, PEER_UDP]

            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoked:
                self.assertEqual(daemon_suite.compare(args, owners), 0)

            tcp, udp = (call.args[0] for call in invoked.call_args_list)
            self.assertEqual(udp[1:3], [Path(daemon_suite.__file__).with_name("with-private-network.sh"), PEER_UDP])
            self.assertEqual(udp[5].name, "peer_daemons.py")
            self.assertEqual(udp[udp.index("--comparison-profile") + 1], PEER_UDP)
            for flag in ("--rust-node", "--rust-node-build-log", "--rust-hello", "--rust-hello-build-log"):
                self.assertEqual(udp[udp.index(flag) + 1], tcp[tcp.index(flag) + 1])
            report = json.loads((args.output / PEER_UDP / args.origin / "result.json").read_bytes())
            self.assertEqual(report["kind"], "official-c-rust-direct-udp-peer")
            self.assertEqual(report["cases"].keys(),
                             {f"ipv{family}-{dialer}-dials" for family in (4, 6) for dialer in ("c", "rust")})

    def test_gns_peer_capture_uses_the_existing_native_builds(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory).resolve())
            args.profiles = ["gns"]
            args.retain_evidence = True
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            (argv,), _ = invoke.call_args
            self.assertIn("--capture-peer-linux-images", argv)
            self.assertNotIn("--capture-linux-images", argv)
            self.assertEqual(argv[argv.index("--rust-native-build") + 1],
                             daemon_suite.REVIEWED_BUILDS[GNS_LOCAL].build_path(args.build_logs))
            self.assertEqual(argv[argv.index("--rust-statistics-watch-build") + 1],
                             args.rust_statistics_watch_build)
            for role, target in daemon_suite.roles("gns").items():
                self.assertEqual(argv[argv.index(role + "-build-log") + 1], target.log(args.build_logs))

    def test_gns_linux_qualification_captures_local_evidence_without_changing_extended_cases(self):
        for origin in daemon_suite.BUILD_ORIGINS:
            with self.subTest(origin=origin), tempfile.TemporaryDirectory() as directory:
                args, owners = comparison_inputs(Path(directory).resolve())
                args.qualify_gns_local = True
                args.retain_evidence = True
                args.origin = origin
                with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                    self.assertEqual(daemon_suite.compare(args, owners), 0)

                launched = {argv[2]: argv for (argv,), _ in invoke.call_args_list
                            if argv[0] == "sh" and argv[2] in {"gns", GNS_LOCAL, GNS_DELEGATION}}
                local = launched[GNS_LOCAL]
                self.assertEqual(local[local.index("--rust-statistics-watch-build") + 1],
                                 args.rust_statistics_watch_build)
                self.assertIn("--capture-linux-images", local)
                for role, target in daemon_suite.roles(GNS_LOCAL).items():
                    self.assertEqual(local[local.index(role + "-build-log") + 1], target.log(args.build_logs))
                self.assertNotIn("--capture-linux-images", launched[GNS_DELEGATION])
                for profile in (GNS_LOCAL, GNS_DELEGATION):
                    argv = launched[profile]
                    self.assertEqual(argv[argv.index("--comparison-profile") + 1], profile)
                    self.assertNotIn("--case", argv)
                extended = launched["gns"]
                self.assertNotIn("--capture-linux-images", extended)
                self.assertIn("--capture-peer-linux-images", extended)
                for profile, expected in ((GNS_LOCAL, DIRECTIONS), (GNS_DELEGATION, DIRECTIONS),
                                          ("gns", daemon_suite.PROFILES["gns"].cases)):
                    result = json.loads((args.output / profile / origin / "result.json").read_bytes())
                    self.assertEqual(result["directions"].keys(), set(expected))

    def test_arm_profiles_reuse_native_managers_and_directional_statistics_builds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            watch_service = root / "watch service" / "gnunet-service-statistics"
            args, owners = comparison_inputs(root, statistics=watch_service)
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                self.assertEqual(daemon_suite.compare(args, owners), 0)

            calls = [call.args[0] for call in invoke.call_args_list]
            launched = {argv[argv.index("--output") + 1].parent.name: argv for argv in calls}
            arm = launched["arm"]
            self.assertEqual(arm[2].name, "arm_daemons.py")
            self.assertNotIn("--capture-linux-images", arm)
            logs = {argument: arm[index + 1] for index, argument in enumerate(arm)
                    if str(argument).endswith("-build-log")}
            self.assertEqual(logs, {
                "--rust-client-build-log": args.build_logs / "bin-gnunet-arm.jsonl",
                "--rust-service-build-log": args.build_logs / "bin-gnunet-service-arm.jsonl",
                "--rust-helper-build-log": args.build_logs / "bin-gnunet-arm-spawn-helper.jsonl",
            })
            for profile in ("arm", "arm_activation", "gns"):
                argv = launched[profile]
                self.assertEqual(argv[argv.index("--rust-statistics") + 1], watch_service)
            activation = launched["arm_activation"]
            self.assertEqual(activation[2].name, "arm_activation.py")
            self.assertNotIn("--capture-linux-images", activation)
            self.assertEqual(activation[activation.index("--rust-statistics-client") + 1], args.rust_statistics_client)
            self.assertTrue(all(activation[activation.index(flag) + 1] == path for flag, path in logs.items()))
            self.assertNotIn("--rust-statistics-client", arm)
            self.assertNotIn("--capture-linux-images", launched["gns"])
            self.assertFalse(any(str(argument).endswith("-build-log") for argument in launched["gns"]))

    def test_network_profiles_use_separate_namespaces_and_only_resolver_enables_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory))
            args.retain_evidence = True
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            calls = [call.args[0] for call in invoke.call_args_list]
            wrapped = {argv[2]: argv for argv in calls if argv[0] == "sh"}
            self.assertEqual(wrapped.keys(), {"resolver", "dht", "gns", "nat_test", "dns_caller", PEER_TCP, PEER_UDP})
            self.assertEqual([argv for argv in calls if "--private-dns" in argv], [wrapped["resolver"]])
            for profile, argv in wrapped.items():
                self.assertEqual(argv[1], Path(__file__).with_name("with-private-network.sh"))
                self.assertEqual(argv[5].name, daemon_suite.PROFILES[profile].runner)
            dht = wrapped["dht"]
            roles = {arg: dht[i + 1].name for i, arg in enumerate(dht)
                     if str(arg).startswith("--rust-") and not arg.endswith("-build-log")}
            self.assertEqual(roles, {"--rust-client": "gnunet-dht-get", "--rust-put": "gnunet-dht-put",
                                     "--rust-monitor": "gnunet-dht-monitor", "--rust-hello": "gnunet-dht-hello",
                                     "--rust-service": "gnunet-service-dht", "--rust-pils": "gnunet-service-pils"})
            self.assertIn("--capture-linux-images", dht)
            for role, target in roles.items():
                self.assertEqual(dht[dht.index(role + "-build-log") + 1].name,
                                 f"bin-{target}.jsonl")
            nat_test = wrapped["nat_test"]
            self.assertIn("--capture-linux-images", nat_test)
            for role, program in (("client", "gnunet-nat-auto"), ("service", "gnunet-nat-server"),
                                  ("nat", "gnunet-service-nat")):
                option = f"--rust-{role}"
                self.assertEqual(nat_test[nat_test.index(option) + 1].name, program)
                self.assertEqual(nat_test[nat_test.index(option + "-build-log") + 1],
                                 (args.build_logs / f"bin-{program}.jsonl").resolve())
            gns = wrapped["gns"]
            self.assertEqual(gns[gns.index("--rust-statistics") + 1], args.rust_statistics)
            self.assertEqual(gns[gns.index("--rust-zonemaster") + 1].name, "gnunet-service-zonemaster")
            for role in ("hello", "monitor"):
                self.assertEqual(gns[gns.index("--rust-dht-" + role) + 1].name, "gnunet-dht-" + role)
            dns = wrapped["dns_caller"]
            self.assertEqual(dns[dns.index("--rust-service") + 1].name, "gnunet-service-dns")
            singleton = next(argv for argv in calls if Path(argv[2]).name == "secretsharing_singleton.py")
            roles = {arg: singleton[i + 1].name for i, arg in enumerate(singleton) if str(arg).startswith("--rust-")}
            self.assertEqual(roles, {"--rust-service": "gnunet-service-secretsharing"})
            fs_scanner = next(argv for argv in calls if Path(argv[2]).name == "fs_directory_scanner.py")
            self.assertIn("--capture-images", fs_scanner)
            pils = next(argv for argv in calls if Path(argv[2]).name == "pils_daemons.py")
            roles = {arg: pils[i + 1].name for i, arg in enumerate(pils) if str(arg).startswith("--rust-")}
            self.assertEqual(roles, {"--rust-service": "gnunet-service-pils", "--rust-client": "pils-client",
                                     "--rust-identity": "gnunet-pils",
                                     "--rust-service-build-log": "bin-gnunet-service-pils.jsonl",
                                     "--rust-client-build-log": "example-pils-client.jsonl",
                                     "--rust-identity-build-log": "bin-gnunet-pils.jsonl"})

    def test_peerstore_runs_the_public_client_example_and_daemon_directly(self):
        targets = {"--rust-client": daemon_suite.Target("example", "peerstore-client"),
                   "--rust-service": daemon_suite.Target("bin", "gnunet-service-peerstore")}
        self.assertEqual(daemon_suite.roles("peerstore"), targets)
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory))
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            output = args.output / "peerstore" / args.origin
            argv, = (call.args[0] for call in invoke.call_args_list if output in call.args[0])
            self.assertEqual(argv[:3], [sys.executable, "-B", daemon_suite.TOOLS / "reference/peerstore_daemons.py"])
            for flag, target in targets.items():
                self.assertEqual(argv[argv.index(flag) + 1], Path(directory) / "unusual build directory" / target.name)

    def test_namespace_wrapper_rejects_an_unknown_profile_or_missing_command(self):
        wrapper = Path(__file__).with_name("with-private-network.sh")
        for args, diagnostic in (([], b"usage:"), (["other", "true"], b"usage:"),
                                 *(([name], b"missing comparison command") for name in daemon_suite.PRIVATE_NETWORK)):
            with self.subTest(args=args):
                result = subprocess.run(["sh", wrapper, *args], capture_output=True, timeout=2)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr.startswith(diagnostic), result.stderr)

    def test_startup_failures_leave_results_and_preserve_runner_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args, owners = comparison_inputs(root)
            run = daemon_suite.subprocess.run

            def launch(argv):
                profile = argv[argv.index("--output") + 1].parent.name
                if profile == "resolver":
                    return run([sys.executable, "-c", "raise SystemExit(19)"])
                if profile == "arm":
                    return run([root / "missing-executable"])
                if profile == "nat_auto":
                    return run([sys.executable, "-c", "pass"])
                return runner_report(argv, code=int(profile == "nat"))

            with patch.object(daemon_suite.subprocess, "run", side_effect=launch), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(daemon_suite.compare(args, owners), 1)
            reports = {p.parent.parent.name: json.loads(p.read_bytes()) for p in args.output.rglob("result.json")}
            self.assertEqual(reports.keys(), daemon_suite.PROFILES.keys() - daemon_suite.GNS_LOCAL_PROFILES)
            self.assertEqual(reports["resolver"]["exit_code"], 19)
            self.assertIn("FileNotFoundError", reports["arm"]["failure"])
            self.assertEqual(reports["nat"]["status"], "failed")
            self.assertTrue(reports["nat"]["from_runner"])
            self.assertEqual(reports["nat_test"]["status"], "passed")
            self.assertEqual(reports["nat_auto"]["status"], "failed")
            self.assertIn("without a result", reports["nat_auto"]["failure"])

    def test_ci_cannot_reuse_old_artifact_messages_after_metadata_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            args, _ = comparison_inputs(Path(directory))
            with patch.object(daemon_suite, "workspace_targets", side_effect=ValueError("invalid workspace")):
                with self.assertRaisesRegex(ValueError, "invalid workspace"):
                    daemon_suite.build(args)
            self.assertEqual(list(args.build_logs.iterdir()), [])

    def test_a_pass_requires_the_matching_build_and_observations_from_both_peers(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "dht" / "published"
            runner_report(["--output", output])
            file = output / "result.json"
            original = file.read_text()
            def check():
                daemon_suite.require_comparison_result(output, "dht", "published", 0)
            check()
            manifest = output / "reference-build.json"
            raw_manifest = manifest.read_bytes()
            manifest.write_bytes(raw_manifest + b" ")
            with self.assertRaisesRegex(ValueError, "invalid retained reference build artifact"):
                check()
            manifest.write_bytes(raw_manifest)
            for change in (lambda r: r.clear(),
                           lambda r: r.update(reference_build_kind=daemon_suite.BUILD_ORIGINS["pinned"]),
                           lambda r: r["cases"].pop("Rust-to-C"),
                           lambda r: r["cases"][DHT_PEERS]["nodes"].pop("rust"),
                           lambda r: r["cases"][DHT_PEERS]["nodes"]["rust"].update(checks=[]),
                           lambda r: r["cases"][DHT_PEERS]["transfers"].pop("Rust-to-C"),
                           lambda r: r["cases"]["C-to-Rust"].update(cleanup_errors=["child still running"])):
                report = json.loads(original)
                change(report)
                report["status"] = "passed"
                file.write_text(json.dumps(report))
                with self.assertRaises(ValueError):
                    check()

            report = json.loads(original)
            c_node = report["cases"][DHT_PEERS]["nodes"]["c"]
            c_node["checks"] = [entry for entry in c_node["checks"] if entry["name"] != "remote-test-block"]
            file.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "c: missing DHT observations.*remote-test-block"):
                check()

            for case, (_, mode) in DHT_SQLITE_CASES.items():
                required = "sqlite-cache-restart-miss" if mode == "memory" else "sqlite-temporary-retired"
                with self.subTest(case=case, required=required):
                    report = json.loads(original)
                    checks = report["cases"][case]["checks"]
                    checks[:] = [entry for entry in checks if entry["name"] != required]
                    file.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, f"missing DHT observations.*{required}"):
                        check()

    def test_gns_pass_requires_publication_delegation_and_peer_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gns" / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "gns", "pinned", 0)
            result = output / "result.json"
            original = result.read_bytes()
            for direction, required in (("C-to-Rust", "namestore-private-records"),
                                        ("Rust-to-C", "namecache-sqlite-storage"),
                                        ("Rust-to-C", "local-cache-projection"),
                                        ("C-to-Rust", "lookup-aaaa-exact-answer"),
                                        ("Rust-to-C", "delegation-parent-key"),
                                        ("C-to-Rust", "delegate-pkey-key-exact"),
                                        ("Rust-to-C", "delegate-edkey-answer-exact"),
                                        ("C-to-Rust", "withdraw-inventory-stale-row-discarded"),
                                        ("C-to-Rust", "withdraw-monitor-single-cache-write"),
                                        ("C-to-Rust", "withdraw-no-public-put"),
                                        ("C-to-Rust", "replace-monitor-stale-row-discarded"),
                                        ("C-to-Rust", "replace-monitor-local-exact"),
                                        ("C-to-Rust", "replace-monitor-cache-readback"),
                                        ("C-to-Rust", "replace-monitor-public-only"),
                                        ("C-to-Rust", "replace-monitor-dht-readback"),
                                        ("peer-C-to-Rust", "peer-isolated-miss"),
                                        ("peer-Rust-to-C", "peer-source-remote-get"),
                                        ("peer-Rust-to-C", "peer-remote-exact-block")):
                with self.subTest(direction=direction, required=required):
                    report = json.loads(original)
                    checks = report["directions"][direction]["checks"]
                    checks[:] = [check for check in checks if check["name"] != required]
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, f"missing GNS observations.*{required}"):
                        daemon_suite.require_comparison_result(output, "gns", "pinned", 0)

    def test_gns_rechecks_peer_evidence_even_when_artifact_digests_match(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gns" / "published"
            runner_report(["--output", output])
            result = output / "result.json"
            original = result.read_bytes()
            daemon_suite.require_comparison_result(output, "gns", "published", 0)

            def replace(case, name, data, record, digest_field, error):
                artifact = output / case / name
                previous = artifact.read_bytes()
                artifact.write_bytes(data)
                record[digest_field] = hashlib.sha256(data).hexdigest()
                result.write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, error):
                    daemon_suite.require_comparison_result(output, "gns", "published", 0)
                artifact.write_bytes(previous)

            report = json.loads(original)
            case = "peer-C-to-Rust"
            witness = report["directions"][case]["peer_witness"]
            wire = json.loads((output / case / witness["path"]).read_bytes())
            wire["events"][-1][1] = 2  # The connection used for the isolated lookup.
            replace(case, witness["path"], json.dumps(wire).encode(), witness, "sha256", "not the exact block")

            report = json.loads(original)
            case = "peer-Rust-to-C"
            remote = next(command for command in report["directions"][case]["commands"]
                          if command["name"] == "peer-remote")
            replace(case, remote["stdout"], f"{PRIVATE_ADDRESS}\n{PUBLIC_ADDRESS}\n".encode(), remote,
                    "stdout_sha256", "lookup answers disagree with the public/private contract")

            report = json.loads(original)
            resolver = next(command for command in report["directions"][case]["commands"]
                            if command["name"] == "requester-gns")
            config = resolver["configuration"]
            replace(case, config["path"], b"missing section header\n", config, "sha256",
                    "invalid retained GNS peer configuration")

    def test_gns_attribution_rejects_a_different_relay_process_or_epoch(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gns" / "published"
            runner_report(["--output", output, "--capture-peer-linux-images"])
            result = output / "result.json"
            original = result.read_bytes()
            case = "peer-C-to-Rust"
            witness = output / case / WITNESS_FILENAME
            raw = witness.read_bytes()

            def verify():
                daemon_suite.require_comparison_result(output, "gns", "published", 0,
                                                       retain_evidence=True)

            verify()
            for relay, connection, endpoint, substitute in (
                ("source", 1, 3, "source-monitor"),
                ("warm", 1, 4, "requester-dht-restarted"),
                ("cold", 3, 4, "requester-dht"),
                ("cold", 1, 3, "requester-gns"),
            ):
                with self.subTest(relay=relay, substitute=substitute):
                    report, trace = json.loads(original), json.loads(raw)
                    row = report["directions"][case]
                    other = next(command for command in row["commands"] if command["name"] == substitute)
                    opened = next(event for event in trace["events"] if event[:3] == ["open", relay, connection])
                    opened[endpoint][0] = other["pid"]
                    changed = json.dumps(trace).encode()
                    witness.write_bytes(changed)
                    row["peer_witness"]["sha256"] = hashlib.sha256(changed).hexdigest()
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, f"credentials do not match the {relay} actors"):
                        verify()

            report = json.loads(original)
            trace = json.loads(raw)
            trace["schema"] = 1
            trace["events"] = [event for event in trace["events"] if event[0] != "open"]
            changed = json.dumps(trace).encode()
            witness.write_bytes(changed)
            report["directions"][case]["peer_witness"]["sha256"] = hashlib.sha256(changed).hexdigest()
            result.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "lacks Unix relay credentials"):
                verify()

    def test_gns_capture_binds_frozen_mappings_and_the_full_daemon_set(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gns" / "published"
            runner_report(["--output", output, "--capture-peer-linux-images"])
            result = output / "result.json"
            original = result.read_bytes()

            def verify():
                daemon_suite.require_comparison_result(output, "gns", "published", 0,
                                                       retain_evidence=True)

            verify()
            report = json.loads(original)
            commands = report["directions"]["peer-C-to-Rust"]["commands"]
            service = next(row for row in commands if row["name"] == "c-namecache")
            for change, error in (
                (lambda epoch: epoch["mapped_files"][0].update(mapped_path="/tmp/wrong-namecache"),
                 "did not map the declared executable"),
                (lambda epoch: epoch["mapped_files"][1].update(inode=epoch["mapped_files"][0]["inode"]),
                 "repeated Linux process image identity"),
                (lambda epoch: epoch.update(loaded_files={}),
                 "dependency inventory differs"),
            ):
                with self.subTest(error=error):
                    epoch = json.loads(json.dumps(service["ready_images"]))
                    change(epoch)
                    service.update(ready_images=epoch, pre_stop_images=epoch)
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, error):
                        verify()
                    ref = json.loads(original)["directions"]["peer-C-to-Rust"]["commands"][commands.index(service)]
                    service.update(ready_images=ref["ready_images"], pre_stop_images=ref["pre_stop_images"])

            commands.remove(service)
            result.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "uncorrelated GNS peer command transcript|daemon set or order"):
                verify()

            result.write_bytes(original)
            image = output / service["ready_images"]["binary"]["path"]
            original_image = image.read_bytes()
            image.write_bytes(original_image + b" replacement")
            with self.assertRaisesRegex(ValueError, "invalid retained Linux process image"):
                verify()
            image.unlink()
            with self.assertRaisesRegex(ValueError, "missing retained Linux process image"):
                verify()

    def test_dns_pass_requires_the_correlated_helper_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "dns_caller" / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "dns_caller", "pinned", 0)
            result = output / "result.json"
            report = json.loads(result.read_bytes())
            checks = report["directions"]["C-to-Rust"]["checks"]
            checks[:] = [check for check in checks if check["name"] != "helper-correlated-dns-reply"]
            result.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "missing DNS_CALLER observations.*helper-correlated-dns-reply"):
                daemon_suite.require_comparison_result(output, "dns_caller", "pinned", 0)

    def test_nat_auto_requires_each_direction_to_exercise_its_own_client(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "nat_auto" / "pinned"
            runner_report(["--output", output])
            result = output / "result.json"
            original = result.read_bytes()
            for case, missing in (("C-to-Rust", "c-api-change-proposal"),
                                  ("C-to-Rust", "c-api-no-change-proposal"),
                                  ("C-to-Rust", "publish-received-successful-unclassified-reply"),
                                  ("Rust-to-C", "only-enable-upnp-changed"),
                                  ("Rust-to-C", "repeat-keeps-configuration")):
                with self.subTest(case=case, missing=missing):
                    report = json.loads(original)
                    cases = report["directions"]
                    checks = cases[case]["checks"]
                    misplaced = next(item for item in checks if item["name"] == missing)
                    checks.remove(misplaced)
                    other = next(key for key in cases if key != case)
                    cases[other]["checks"].append(misplaced)
                    result.write_text(json.dumps(report))
                    with self.assertRaises(ValueError):
                        daemon_suite.require_comparison_result(output, "nat_auto", "pinned", 0)

    def test_nat_ipv6_result_requires_the_selected_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / NAT_IPV6 / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, NAT_IPV6, "pinned", 0)
            with self.assertRaisesRegex(ValueError, "wrong NAT comparison profile"):
                daemon_suite.require_comparison_result(output, "nat", "pinned", 0)

    def test_nat_auto_distinguishes_verified_c_publication_from_an_unchanged_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "nat_auto" / "published"
            runner_report(["--output", output])
            result = output / "result.json"
            report = json.loads(result.read_bytes())
            client = report["directions"]["C-to-Rust"]
            snapshots = client["configurations"]
            recorded = client["publication_observations"]["publish"]
            def verify():
                result.write_text(json.dumps(report))
                daemon_suite.require_comparison_result(output, "nat_auto", "published", 0)

            verify()  # The known C behavior produces no file change.
            recorded["timestamps_changed"] = True
            with self.assertRaisesRegex(ValueError, "outcome disagrees"):
                verify()
            recorded.update(publication="published", configuration_changed=True)
            with self.assertRaisesRegex(ValueError, "lacks a verified configuration change"):
                verify()
            client["checks"].append({"name": "only-enable-upnp-changed", "passed": True})
            root = output / "C-to-Rust"
            published = (root / snapshots["client_upnp_enabled"]["path"]).read_bytes()
            snapshots["client_after_publish"] = retained_config(root, "client_after_publish", published)
            verify()
            (root / snapshots["client_after_publish"]["path"]).write_bytes(published + b"changed")
            with self.assertRaisesRegex(ValueError, "invalid retained configuration"):
                verify()

    def test_fs_metadata_uses_installed_program_targets_and_requires_both_records(self):
        targets = {"--rust-publish": "gnunet-publish", "--rust-identity": "gnunet-identity",
                   "--rust-identity-service": "gnunet-service-identity", "--rust-datastore": "gnunet-service-datastore"}
        self.assertEqual(daemon_suite.roles("fs_metadata"), {role: daemon_suite.Target("bin", name)
                                                            for role, name in targets.items()})
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "fs_metadata" / "published"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "fs_metadata", "published", 0)
            result = output / "result.json"
            original = result.read_bytes()
            for kind in ("ksk", "sks"):
                with self.subTest(kind=kind):
                    name = f"{kind}-authenticated-c-metadata"
                    report = json.loads(original)
                    checks = report["directions"]["Rust-to-C"]["checks"]
                    checks[:] = [check for check in checks if check["name"] != name]
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, f"missing FS_METADATA observations.*{name}"):
                        daemon_suite.require_comparison_result(output, "fs_metadata", "published", 0)

    def test_fs_scanner_checks_retained_trace_images_and_exact_stdout(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "fs_directory_scanner" / "published"
            runner_report(["--output", output])
            result = output / "result.json"
            report = json.loads(result.read_bytes())
            direction = output / "C-to-Rust"
            row = report["directions"]["C-to-Rust"]
            observed = row["process_observations"]
            case = "metadata"
            entry = observed[case]
            trace_file = direction / entry["path"]
            original_trace = trace_file.read_bytes()

            def verify():
                result.write_text(json.dumps(report))
                daemon_suite.require_comparison_result(output, "fs_directory_scanner", "published", 0, retain_evidence=True)

            verify()
            del observed[case]
            with self.assertRaisesRegex(ValueError, "missing FS scanner process observations"):
                verify()
            observed[case] = entry
            trace_file.unlink()
            with self.assertRaisesRegex(ValueError, "missing retained FS scanner artifact"):
                verify()

            changed = json.loads(original_trace)
            changed["sigterm"][0]["sender_pid"] = changed["helper"]["pid"]
            raw = json.dumps(changed).encode()
            trace_file.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "invalid retained FS scanner artifact"):
                verify()
            entry["sha256"] = hashlib.sha256(raw).hexdigest()
            with self.assertRaisesRegex(ValueError, "unexpected scanner .*termination"):
                verify()
            trace_file.write_bytes(original_trace)
            entry["sha256"] = hashlib.sha256(original_trace).hexdigest()

            helper = changed["helper"]["images"]["exiting"]["binary"]
            image = trace_file.parent / helper["path"]
            contents = image.read_bytes()
            image.write_bytes(contents + b"replacement")
            with self.assertRaisesRegex(ValueError, "invalid retained FS scanner image"):
                verify()
            image.write_bytes(contents)

            command = next(command for command in row["commands"] if command["name"] == case)
            stdout = direction / command["stdout"]
            changed = stdout.read_bytes().replace(b"finished=1", b"finished=0")
            stdout.write_bytes(changed)
            command["stdout_sha256"] = hashlib.sha256(changed).hexdigest()
            with self.assertRaisesRegex(ValueError, "output disagrees with the expected outcome"):
                verify()

    def test_live_fs_scanner_checks_loaded_official_libraries_without_image_copies(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "fs_directory_scanner" / "pinned"
            runner_report(["--output", output, "--observe-exec"])
            self.assertFalse(list(output.rglob("runtime-images")))
            daemon_suite.require_comparison_result(output, "fs_directory_scanner", "pinned", 0)
            with self.assertRaisesRegex(ValueError, "invalid Linux process image mapping"):
                daemon_suite.require_comparison_result(output, "fs_directory_scanner", "pinned", 0, retain_evidence=True)

            result = output / "result.json"
            report = json.loads(result.read_bytes())
            trace_ref = report["directions"]["C-to-Rust"]["process_observations"]["metadata"]
            trace_file = output / "C-to-Rust" / trace_ref["path"]
            trace = json.loads(trace_file.read_bytes())
            trace["caller"]["images"]["launching_helper"]["mapped_files"].pop()
            raw = json.dumps(trace).encode()
            trace_file.write_bytes(raw)
            trace_ref["sha256"] = hashlib.sha256(raw).hexdigest()
            result.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "did not load the official scan libraries"):
                daemon_suite.require_comparison_result(output, "fs_directory_scanner", "pinned", 0)

    def test_fs_scanner_depth_limit_requires_both_c_failure_and_rust_error_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "fs_directory_scanner" / "published"
            runner_report(["--output", output])
            result = output / "result.json"
            report = json.loads(result.read_bytes())
            root = output / "C-to-Rust"
            commands = {command["name"]: command for command in report["directions"]["C-to-Rust"]["commands"]}
            wire = commands[DEPTH_WIRE]
            wire_file = root / wire["stdout"]
            original = wire_file.read_bytes()

            def verify():
                result.write_text(json.dumps(report))
                daemon_suite.require_comparison_result(output, "fs_directory_scanner", "published", 0, retain_evidence=True)

            verify()
            for stream in (original[:-4], original + original[-4:]):
                wire_file.write_bytes(stream)
                wire["stdout_sha256"] = hashlib.sha256(stream).hexdigest()
                with self.assertRaisesRegex(ValueError, "exactly one empty ERROR frame"):
                    verify()
            wire_file.write_bytes(original)
            wire["stdout_sha256"] = hashlib.sha256(original).hexdigest()

            fixture = wire["argv"][1]
            wire["argv"][1] += "-replacement"
            with self.assertRaisesRegex(ValueError, f"{DEPTH_WIRE}: invalid FS scanner command outcome"):
                verify()
            wire["argv"][1] = fixture

            caller = commands[DEPTH_CASE]
            caller_stdout = (root / caller["stdout"]).read_bytes().replace(b"discarded", b"published")
            (root / caller["stdout"]).write_bytes(caller_stdout)
            caller["stdout_sha256"] = hashlib.sha256(caller_stdout).hexdigest()
            with self.assertRaisesRegex(ValueError, f"{DEPTH_CASE}: .*disagrees with the expected outcome"):
                verify()

    def test_fs_scanner_relocated_artifacts_use_the_original_process_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            capture = base / "fs_directory_scanner" / "published"
            runner_report(["--output", capture])
            output = capture.rename(base / "downloaded")
            report = json.loads((output / "result.json").read_bytes())
            direction = "C-to-Rust"
            row = report["directions"][direction]

            def verify(**options):
                return require_fs_scan_result(output, direction, row, report, **options)

            verified = verify(relocated=True)
            self.assertEqual(verified.scans.keys(), set(SCAN_CASES) - {DEPTH_CASE})
            self.assertEqual(verified.artifacts, {path.relative_to(output): hashlib.sha256(path.read_bytes()).hexdigest()
                                                 for path in output.rglob("*")
                                                 if path.is_file() and path.name != "result.json"})
            metadata = verified.scans["metadata"]
            self.assertEqual(metadata.trace_path, Path(direction) / row["process_observations"]["metadata"]["path"])
            self.assertEqual(metadata.stdout_path, Path(direction) / metadata.command["stdout"])
            with self.assertRaisesRegex(ValueError, "invalid built FS scanner caller"):
                verify()

            probe_ref = report["c_probe_build"]
            probe_file = output / probe_ref["path"]
            probe_raw = probe_file.read_bytes()
            probe = json.loads(probe_raw)
            actor = report["participants"]["c_probe"]
            caller_path = actor["path"]
            actor["path"] = str(output.resolve() / "c-probe" / "fs_directory_scanner")
            probe["executable"] = actor
            rebased = json.dumps(probe).encode()
            probe_file.write_bytes(rebased)
            probe_ref["sha256"] = hashlib.sha256(rebased).hexdigest()
            with self.assertRaisesRegex(ValueError, "unexpected FS scanner executable path"):
                verify(relocated=True)
            actor["path"] = caller_path
            probe_file.write_bytes(probe_raw)
            probe_ref["sha256"] = hashlib.sha256(probe_raw).hexdigest()

            trace_ref = row["process_observations"]["metadata"]
            trace_file = output / direction / trace_ref["path"]
            trace_raw = trace_file.read_bytes()
            trace = json.loads(trace_raw)
            escaped_path = str(capture.parent.resolve() / "publication.html")
            trace["caller"]["images"]["executed"]["argv"][2] = escaped_path
            trace["helper"]["images"]["executed"]["argv"][1] = escaped_path
            escaped = json.dumps(trace).encode()
            trace_file.write_bytes(escaped)
            trace_ref["sha256"] = hashlib.sha256(escaped).hexdigest()
            with self.assertRaisesRegex(ValueError, "unexpected FS scanner fixture path"):
                verify(relocated=True)
            trace_file.write_bytes(trace_raw)
            trace_ref["sha256"] = hashlib.sha256(trace_raw).hexdigest()

            case_artifacts = output / direction
            outside = case_artifacts.rename(base / "outside")
            case_artifacts.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "unexpected symlink"):
                verify(relocated=True)
            case_artifacts.unlink()
            outside.rename(case_artifacts)
            verify(relocated=True)

    def test_namestore_rejects_a_missing_restart_read_in_either_direction(self):
        self.assertEqual(daemon_suite.roles("namestore"), {
            "--rust-client": daemon_suite.Target("bin", "gnunet-namestore"),
            "--rust-service": daemon_suite.Target("bin", "gnunet-service-namestore"),
            "--rust-identity-cli": daemon_suite.Target("bin", "gnunet-identity"),
            "--rust-identity-service": daemon_suite.Target("bin", "gnunet-service-identity"),
        })
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "namestore" / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "namestore", "pinned", 0)
            result = output / "result.json"
            original = result.read_text()
            for direction in ("C-to-Rust", "Rust-to-C"):
                with self.subTest(direction=direction):
                    report = json.loads(original)
                    checks = report["directions"][direction]["checks"]
                    checks[:] = [check for check in checks if check["name"] != "list-after-restart-exact-records"]
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, "missing NAMESTORE observations.*list-after-restart"):
                        daemon_suite.require_comparison_result(output, "namestore", "pinned", 0)

    def test_datastore_requires_sqlite_readiness_and_restart_observations(self):
        self.assertEqual(daemon_suite.roles("datastore"), {
            "--rust-client": daemon_suite.Target("bin", "gnunet-datastore"),
            "--rust-service": daemon_suite.Target("bin", "gnunet-service-datastore"),
        })
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "datastore" / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "datastore", "pinned", 0)
            result = output / "result.json"
            original = result.read_bytes()
            for direction, observation in (("C-to-Rust", "datastore-initialized-stdout"),
                                           ("C-to-Rust", "datastore-restarted-initialized-stdout"),
                                           ("C-to-Rust", "dump-after-restart-exact-backup"),
                                           ("Rust-to-C", "dump-after-restart-exact-backup"),
                                           ("Rust-to-C", "statistics-stopped-on-request")):
                with self.subTest(direction=direction, observation=observation):
                    report = json.loads(original)
                    checks = report["directions"][direction]["checks"]
                    checks[:] = [check for check in checks if check["name"] != observation]
                    result.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, f"missing DATASTORE observations.*{observation}"):
                        daemon_suite.require_comparison_result(output, "datastore", "pinned", 0)

    def test_namecache_requires_replacement_and_durable_deletion_in_both_directions(self):
        self.assertEqual(daemon_suite.roles("namecache"), {
            "--rust-client": daemon_suite.Target("example", "namecache-client"),
            "--rust-service": daemon_suite.Target("bin", "gnunet-service-namecache"),
        })
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "namecache" / "pinned"
            runner_report(["--output", output])
            daemon_suite.require_comparison_result(output, "namecache", "pinned", 0)
            result = output / "result.json"
            original = result.read_bytes()
            for direction in ("C-to-Rust", "Rust-to-C"):
                required = ["restart-hit-exact-result", "durable-miss-exact-result",
                            "namecache-restarted-opens-sqlite", "namecache-after-delete-opens-sqlite"]
                if direction == "C-to-Rust":
                    required.append("durable-miss-verified-exact-result")
                for observation in required:
                    with self.subTest(direction=direction, observation=observation):
                        report = json.loads(original)
                        checks = report["directions"][direction]["checks"]
                        checks[:] = [check for check in checks if check["name"] != observation]
                        result.write_text(json.dumps(report))
                        with self.assertRaisesRegex(ValueError, f"missing NAMECACHE observations.*{observation}"):
                            daemon_suite.require_comparison_result(output, "namecache", "pinned", 0)

    def test_can_compare_namecache_without_unrelated_daemon_actors(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory), statistics=None)
            args.profiles = ["namecache", "namecache"]
            targets = daemon_suite.roles("namecache")
            owners = {target: owners[target] for target in targets.values()}
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke:
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            invoke.assert_called_once()
            argv, = invoke.call_args.args
            self.assertEqual(argv[2].name, "namecache_daemons.py")
            self.assertNotIn("--rust-statistics", argv)
            for flag, target in targets.items():
                self.assertEqual(argv[argv.index(flag) + 1].name, target.name)
                self.assertNotIn(flag + "-build-log", argv)

    def test_build_isolates_each_target_and_continues_after_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory))
            originals = {t: t.log(args.build_logs).read_bytes() for t in owners}
            failed = sorted(owners)[0]
            seen = []

            def build(command, *, cwd, stdout, check):
                self.assertEqual(command.count("-p"), 1)
                self.assertEqual(command.count("--bin") + command.count("--example"), 1)
                self.assertEqual(command[command.index("--target-dir") + 1], str(args.target_dir.resolve()))
                kind = "bin" if "--bin" in command else "example"
                target = daemon_suite.Target(kind, command[command.index("--" + kind) + 1])
                package, = owners[target]
                self.assertEqual(command[command.index("-p") + 1], package.package)
                self.assertEqual(command[command.index("--features") + 1:] if "--features" in command else [],
                                 list(package.features))
                seen.append(target)
                stdout.write(originals[target])
                if target == failed:
                    raise subprocess.CalledProcessError(1, command)

            with (patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(daemon_suite.subprocess, "run", side_effect=build), contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(daemon_suite.build(args), 1)
            self.assertCountEqual(seen, owners.keys())
            for target, raw in originals.items():
                log = target.log(args.build_logs)
                if target == failed:
                    self.assertFalse(log.exists())
                    log = log.with_suffix(".incomplete.jsonl")
                self.assertEqual(log.read_bytes(), raw)

    def test_build_source_state_uses_each_reviewed_receipt_entry(self):
        revision = "a" * 40

        def git(argv, *, text=False):
            if "status" in argv:
                self.assertFalse(text)
                return b""
            self.assertIn("rev-parse", argv)
            self.assertTrue(text)
            return revision + "\n"

        reviewed_sources = {"core": "tools/reference/core_self_client.c",
                            "fs_directory_scanner": "tools/reference/fs/directory_scanner.c",
                            "fs_metadata": "tools/reference/fs/metadata_reader.c",
                            "gns_local": "tools/reference/gns_daemons.py",
                            "namecache": "tools/reference/namecache_daemons.py",
                            "namestore": "tools/reference/namestore_daemons.py",
                            PEER_TCP: "tools/reference/core_peer_client.c",
                            PEER_UDP: "tools/ci/reference/peer_udp_result.py"}
        lockfile = daemon_suite.sha256(daemon_suite.ROOT / "Cargo.lock")
        with patch.object(daemon_suite.subprocess, "check_output", side_effect=git):
            for profile, unique_input in reviewed_sources.items():
                with self.subTest(profile=profile):
                    spec = daemon_suite.REVIEWED_BUILDS[profile]
                    actual, inputs = daemon_suite.reviewed_source_state(spec)
                    self.assertEqual(actual, revision)
                    self.assertEqual(inputs["Cargo.lock"], lockfile)
                    self.assertEqual(inputs[unique_input], daemon_suite.sha256(daemon_suite.ROOT / unique_input))

    def test_fs_build_binds_the_actual_actor_and_drops_stale_evidence_on_input_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            args, owners = comparison_inputs(root)
            args.profiles = args.reviewed_builds = ["fs_directory_scanner"]
            target = daemon_suite.FS_SCANNER_TARGET
            package, = owners[target]
            log = target.log(args.build_logs)
            artifact, finished = map(json.loads, log.read_bytes().splitlines())
            executable = args.target_dir / "debug" / target.name
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"\x7fELFexample")
            executable.chmod(0o700)
            artifact["executable"] = str(executable)
            cargo_messages = (json.dumps(artifact) + "\n" + json.dumps(finished) + "\n").encode()
            compiler = "/tools/rustc"
            compiler_info = b"host: x86_64-unknown-linux-gnu\n"
            lock = root / "Cargo.lock"
            lock.write_text("# fixed lockfile\n")
            receipt = daemon_suite.REVIEWED_BUILDS["fs_directory_scanner"].build_path(args.build_logs)
            snapshot = ("commit", {"Cargo.lock": daemon_suite.sha256(lock)})
            expected = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
                        "--target-dir", str(args.target_dir), "-p", package.package, "--bin", target.name]

            def invoke(command, *, cwd, env, check, stdout=None, **options):
                self.assertEqual(cwd, root)
                self.assertTrue(check)
                self.assertEqual(env["RUSTC"], compiler)
                self.assertFalse(env["RUSTC_WRAPPER"])
                if command[0] == compiler:
                    self.assertEqual(command, [compiler, "-vV"])
                    return subprocess.CompletedProcess(command, 0, stdout=compiler_info)
                self.assertEqual(command, expected)
                stdout.write(cargo_messages)

            with (patch.object(daemon_suite, "ROOT", root),
                  patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(rust_evidence.platform, "system", return_value="Linux"),
                  patch.object(rust_evidence.shutil, "which", return_value=compiler),
                  patch.object(daemon_suite, "reviewed_source_state", side_effect=(snapshot, snapshot, snapshot, ("other", {}))),
                  patch.object(daemon_suite.subprocess, "run", side_effect=invoke),
                  contextlib.redirect_stderr(io.StringIO()) as errors):
                self.assertEqual(daemon_suite.build(args), 0)
                record = json.loads(receipt.read_bytes())
                self.assertEqual(record["argv"], expected)
                self.assertEqual(record["source_revision"], snapshot[0])
                self.assertEqual(record["source_inputs"], snapshot[1])
                for key, path in {"binary": executable, "cargo_log": log, "lockfile": lock,
                                  "compiler": receipt.with_name("rustc-info.txt")}.items():
                    self.assertEqual(record[key], {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
                self.assertEqual(daemon_suite.build(args), 1)
            self.assertIn("inputs changed during the Rust build", errors.getvalue())
            self.assertFalse(receipt.exists())
            # The fresh actor remains usable for ordinary comparisons even
            # though the source drift prevented a reviewed receipt.
            self.assertEqual(log.read_bytes(), cargo_messages)
            self.assertFalse(log.with_suffix(".incomplete.jsonl").exists())

    def test_reviewed_build_emits_one_receipt_only_if_every_selected_actor_built(self):
        for profile in ("fs_metadata", "core", "namestore", "nat", "nat_test", PEER_UDP):
            with self.subTest(profile=profile):
                self.check_multi_actor_build(profile)

    def check_multi_actor_build(self, profile):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            args, owners = comparison_inputs(root)
            args.profiles = args.reviewed_builds = [profile]
            actors = daemon_suite.roles(profile)
            spec = daemon_suite.REVIEWED_BUILDS[profile]
            receipt = spec.build_path(args.build_logs)
            lock = root / "Cargo.lock"
            lock.write_text("# fixed lockfile\n")
            compiler, failed, built = "/tools/rustc", None, {}
            messages = {}
            for target in actors.values():
                target_dir = args.target_dir / "debug"
                if target.kind == "example":
                    target_dir /= "examples"
                executable = target_dir / target.name
                executable.parent.mkdir(parents=True, exist_ok=True)
                executable.write_bytes(b"\x7fELF" + target.name.encode())
                executable.chmod(0o700)
                artifact, end = map(json.loads, target.log(args.build_logs).read_bytes().splitlines())
                artifact["executable"] = str(executable)
                messages[target.name] = (json.dumps(artifact) + "\n" + json.dumps(end) + "\n").encode()

            def invoke(command, *, env, stdout=None, **options):
                self.assertEqual(env["RUSTC"], compiler)
                if command[0] == compiler:
                    return subprocess.CompletedProcess(command, 0, stdout=b"host: x86_64-unknown-linux-gnu\n")
                kind = "--example" if "--example" in command else "--bin"
                binary = command[command.index(kind) + 1]
                built[binary] = command
                stdout.write(messages[binary])
                if binary == failed:
                    raise subprocess.CalledProcessError(1, command)

            with (patch.object(daemon_suite, "ROOT", root),
                  patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(rust_evidence.platform, "system", return_value="Linux"),
                  patch.object(rust_evidence.shutil, "which", return_value=compiler),
                  patch.object(daemon_suite, "reviewed_source_state", return_value=("commit", {"Cargo.lock": daemon_suite.sha256(lock)})),
                  patch.object(daemon_suite.subprocess, "run", side_effect=invoke),
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(daemon_suite.build(args), 0)
                record = json.loads(receipt.read_bytes())
                self.assertEqual(record["kind"], spec.build_kind)
                self.assertEqual(len(record["actors"]), len(actors))
                self.assertEqual(set(built), {target.name for target in actors.values()})
                if profile == "fs_metadata":
                    self.assertEqual(built["gnunet-publish"][-3:], ["--no-default-features", "--features", "fs"])
                    self.assertEqual(built["gnunet-identity"][-3:], ["--no-default-features", "--features", "identity"])
                elif profile == "namestore":
                    self.assertEqual(built["gnunet-namestore"][-3:], ["--no-default-features", "--features", "namestore"])
                    self.assertEqual(built["gnunet-identity"][-3:], ["--no-default-features", "--features", "identity"])
                    for service in ("gnunet-service-identity", "gnunet-service-namestore"):
                        self.assertEqual(built[service][-2:], ["--bin", service])
                elif profile == "core":
                    self.assertEqual(built["native-core-probe"][-2:], ["--example", "native-core-probe"])
                    self.assertEqual(built["gnunet-service-core"][-2:], ["--bin", "gnunet-service-core"])
                elif profile == "nat":
                    for role, program in (("rust_client", "gnunet-nat"), ("rust_service", "gnunet-service-nat")):
                        self.assertEqual(record["actors"][role]["argv"][-2:], ["--bin", program])
                elif profile == PEER_UDP:
                    self.assertEqual(actors, daemon_suite.roles(PEER_TCP))
                    self.assertNotEqual(receipt, daemon_suite.REVIEWED_BUILDS[PEER_TCP].build_path(args.build_logs))
                    self.assertEqual(set(record["actors"]), {"rust_node", "rust_hello"})
                for flag, target in actors.items():
                    actor = record["actors"][flag.removeprefix("--").replace("-", "_")]
                    self.assertEqual(actor["argv"], built[target.name])
                    self.assertEqual(actor["cargo_log"]["path"], str(target.log(args.build_logs)))
                    expected = json.loads(messages[target.name].splitlines()[0])["executable"]
                    self.assertEqual(actor["binary"]["path"], expected)
                failed = next(iter(built))
                self.assertEqual(daemon_suite.build(args), 1)
                self.assertFalse(receipt.exists())

    def test_shared_actor_has_one_native_build_and_separate_reviewed_receipts(self):
        datastore = rust_evidence.Profile("datastore-sqlite", "fixture", "test-datastore-rust-build")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            args, owners = comparison_inputs(root)
            args.profiles = ["datastore", "fs_metadata"]
            args.reviewed_builds = ["all"]
            profiles = daemon_suite.REVIEWED_BUILDS | {"datastore": datastore}
            receipts = {p: profiles[p].build_path(args.build_logs) for p in args.profiles}
            actors = {p: set(daemon_suite.roles(p).values()) for p in args.profiles}
            shared, = actors["datastore"] & actors["fs_metadata"]
            exclusive, = actors["datastore"] - {shared}
            target_messages = {}
            for target in actors["datastore"] | actors["fs_metadata"]:
                binary = args.target_dir / "debug" / target.name
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_bytes(b"\x7fELF" + target.name.encode())
                binary.chmod(0o700)
                cargo, end = map(json.loads, target.log(args.build_logs).read_bytes().splitlines())
                cargo["executable"] = str(binary)
                target_messages[target] = (json.dumps(cargo) + "\n" + json.dumps(end) + "\n").encode()
            lock = root / "Cargo.lock"
            lock.write_bytes(b"# reviewed lockfile\n")
            calls = []
            compiler, failed, unavailable = "/tools/rustc", None, None

            def invoke(argv, *, env=None, stdout=None, **options):
                calls.append(argv)
                if argv[0] == compiler:
                    return subprocess.CompletedProcess(argv, 0, stdout=b"host: x86_64-unknown-linux-gnu\n")
                if argv[0] != "cargo":
                    self.fail(argv)
                target = daemon_suite.Target("bin", argv[argv.index("--bin") + 1])
                if unavailable is None or target != exclusive:
                    self.assertEqual(env["RUSTC"], compiler)
                else:
                    self.assertIsNone(env)
                stdout.write(target_messages[target])
                if target == failed:
                    raise subprocess.CalledProcessError(1, argv)

            def snapshot(spec):
                if spec == unavailable:
                    raise ValueError("unreviewed fixture")
                return "commit", {"Cargo.lock": daemon_suite.sha256(lock), spec.directory: spec.build_kind}

            with (patch.object(daemon_suite, "ROOT", root),
                  patch.object(daemon_suite, "REVIEWED_BUILDS", profiles),
                  patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(rust_evidence.platform, "system", return_value="Linux"),
                  patch.object(rust_evidence.shutil, "which", return_value=compiler),
                  patch.object(daemon_suite, "reviewed_source_state", side_effect=snapshot),
                  patch.object(daemon_suite.subprocess, "run", side_effect=invoke),
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(daemon_suite.build(args), 0)
                self.assertEqual(sum(argv[0] == compiler for argv in calls), 1)
                self.assertEqual(sum(argv[0] == "cargo" and shared.name in argv for argv in calls), 1)
                stored = {profile: json.loads(path.read_bytes()) for profile, path in receipts.items()}
                shared_fs = stored["fs_metadata"]["actors"]["rust_datastore"]
                shared_store = stored["datastore"]["actors"]["rust_service"]
                self.assertEqual(shared_fs, shared_store)
                self.assertNotEqual(stored["fs_metadata"]["source_inputs"], stored["datastore"]["source_inputs"])

                failed = exclusive
                self.assertEqual(daemon_suite.build(args), 1)
                self.assertFalse(receipts["datastore"].exists())
                self.assertTrue(receipts["fs_metadata"].is_file())
                failed = shared
                self.assertEqual(daemon_suite.build(args), 1)
                self.assertFalse(any(path.exists() for path in receipts.values()))

                failed, unavailable = None, datastore
                self.assertEqual(daemon_suite.build(args), 1)
                self.assertFalse(receipts["datastore"].exists())
                self.assertTrue(receipts["fs_metadata"].is_file())
                self.assertTrue(exclusive.log(args.build_logs).is_file())

    def test_recorded_build_must_be_in_selected_profiles(self):
        args = SimpleNamespace(campaign=False, profiles=["core"], reviewed_builds=["fs_metadata"])
        with self.assertRaisesRegex(ValueError, "not selected by --profile: fs_metadata"):
            daemon_suite.build(args)

    def test_campaign_uses_the_dedicated_resolver_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory).resolve())
            args.campaign = True
            originals = {target: target.log(args.build_logs).read_bytes() for target in owners}
            resolver_targets = set(daemon_suite.roles("resolver").values())
            for target in resolver_targets:
                target.log(args.build_logs).unlink()
            built = []

            def build(command, *, cwd, stdout, check):
                target = next(t for t in owners if f"--{t.kind}" in command
                              and command[command.index(f"--{t.kind}") + 1] == t.name)
                stdout.write(originals[target])
                built.append(target)

            with (patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(daemon_suite.subprocess, "run", side_effect=build)):
                self.assertEqual(daemon_suite.build(args), 0)
            self.assertCountEqual(built, owners.keys() - resolver_targets)

            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoked:
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            runs = {path.name for path in args.output.iterdir()}
            self.assertEqual(runs, daemon_suite.PROFILES.keys() - {"resolver"})
            gns, = (call.args[0] for call in invoked.call_args_list if call.args[0][2] == "gns")
            self.assertNotIn("--capture-peer-linux-images", gns)
            self.assertFalse((args.output / "gns" / args.origin / "runtime-images").exists())

            args.campaign = False
            args.profiles = ["resolver"]
            with (patch.object(daemon_suite, "workspace_targets", return_value=owners),
                  patch.object(daemon_suite.subprocess, "run", side_effect=build)):
                self.assertEqual(daemon_suite.build(args), 0)
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report):
                self.assertEqual(daemon_suite.compare(args, owners), 0)
            self.assertTrue((args.output / "resolver" / "pinned" / "result.json").is_file())

    def test_only_the_declared_blocker_remains_eligible_for_release_review(self):
        for profile, code, mutate, expected in (
            ("nat_test", 1, lambda r: None, 0),
            ("nat_test", 0, lambda r: None, 1),
            ("nat_test", 1, lambda r: r["cases"]["C-to-Rust-udp"].update(blocker="unknown-issue"), 1),
            ("nat_test", 1, lambda r: r["cases"]["Rust-to-C-udp"].update(status="failed"), 1),
            ("nat_test", 1, lambda r: r["cases"].pop("Rust-to-C-udp"), 1),
            ("nat", 1, lambda r: r.update(status="blocked", blockers=[NAT_EXIT_BLOCKER]), 1),
        ):
            with self.subTest(profile=profile, code=code, expected=expected), tempfile.TemporaryDirectory() as directory:
                args, owners = comparison_inputs(Path(directory))
                file = args.output / profile / args.origin / "result.json"
                raw = None

                def launch(argv):
                    nonlocal raw
                    if argv[argv.index("--output") + 1].parent.name != profile:
                        return runner_report(argv)
                    response = runner_report(argv, code=code, nat_test_blocked=profile == "nat_test")
                    report = json.loads(file.read_bytes())
                    mutate(report)
                    raw = json.dumps(report).encode()
                    file.write_bytes(raw)
                    return response

                with (patch.object(daemon_suite.subprocess, "run", side_effect=launch),
                      contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO())):
                    self.assertEqual(daemon_suite.compare(args, owners), expected)
                if expected == 0:
                    self.assertEqual(file.read_bytes(), raw)
                    self.assertFalse(file.with_name("runner-result.json").exists())
                else:
                    self.assertEqual(json.loads(file.read_bytes())["status"], "failed")
                    self.assertEqual(file.with_name("runner-result.json").read_bytes(), raw)
                self.assertEqual("upstream lifecycle blocked" in stdout.getvalue(), expected == 0)

    def test_nat_test_known_timeout_requires_the_observed_callback_and_actual_cleanup(self):
        for origin in ("published", "pinned"):
            with self.subTest(origin=origin), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "nat_test" / origin
                runner_report(["--output", output], code=1, nat_test_blocked=True)
                file = output / "result.json"
                original = file.read_bytes()
                valid = json.loads(original)
                kind = daemon_suite.BUILD_ORIGINS[origin]
                source, _ = KNOWN_EXIT_BLOCKER_SOURCES[kind]

                def verify():
                    daemon_suite.require_comparison_result(output, "nat_test", origin, 1)

                with contextlib.redirect_stdout(io.StringIO()):
                    verify()
                    forced = json.loads(original)
                    command = forced["cases"]["C-to-Rust-tcp"]["commands"][-1]
                    command.update(exit_code=-signal.SIGKILL, forced_cleanup=True)
                    file.write_text(json.dumps(forced))
                    verify()
                    del command["forced_cleanup"]
                    file.write_text(json.dumps(forced))
                    with self.assertRaisesRegex(ValueError, "missing NAT-TEST timeout"):
                        verify()
                for diagnostic, mutate in (
                    ("lifecycle blocker", lambda report, row: report["upstream"].update({source: "different"})),
                    ("incorrect NAT-TEST direction or protocol", lambda report, row: row.update(protocol="tcp")),
                    ("missing NAT-TEST observations", lambda report, row: row.update(
                        checks=[{"name": "direct-challenge", "passed": True}])),
                    ("missing NAT-TEST callback", lambda report, row: row["client_outcome"].update(challenge_callback=False)),
                    ("missing NAT-TEST timeout", lambda report, row: row["commands"][-1].update(timed_out=False, exit_code=0)),
                    ("missing NAT-TEST timeout", lambda report, row: row["commands"][-1].update(exit_code=7)),
                    ("wrong NAT-TEST command", lambda report, row: row["commands"][-1]["argv"].__setitem__(0, "/unbound")),
                    ("unsuccessful harness cleanup", lambda report, row: row.update(cleanup_errors=["unreaped"])),
                    ("listener does not belong", lambda report, row: row["commands"][0].update(pid=9)),
                    ("service did not exit", lambda report, row: row["commands"][1].update(forced_kill=True)),
                    ("target does not match", lambda report, row: row.update(target=f"{LOOPBACK}:1")),
                ):
                    report = json.loads(original)
                    mutate(report, report["cases"]["C-to-Rust-udp"])
                    file.write_text(json.dumps(report))
                    with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                        verify()

                # A correct digest is not a substitute for the actual callback transcript.
                for case, transcript in (
                    ("C-to-Rust-udp", b"no challenge\n"),
                    ("Rust-to-C-udp", b"NAT test received original challenge: target=1 transport=Tcp "
                     b"address=AddressId(1, 1); unauthenticated network-path observation\n"),
                ):
                    report = json.loads(original)
                    command = report["cases"][case]["commands"][-1]
                    stdout = output / case / command["stdout"]
                    before = stdout.read_bytes()
                    stdout.write_bytes(transcript)
                    file.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, "invalid retained NAT-TEST artifact"):
                        verify()
                    command["stdout_sha256"] = hashlib.sha256(transcript).hexdigest()
                    file.write_text(json.dumps(report))
                    with self.assertRaisesRegex(ValueError, "transcript has no matching challenge"):
                        verify()
                    stdout.write_bytes(before)

                config = valid["cases"]["C-to-Rust-udp"]["configuration"]
                config_path = output / "C-to-Rust-udp" / config["path"]
                config_path.write_bytes(config_path.read_bytes() + b"\n# changed\n")
                file.write_bytes(original)
                with self.assertRaisesRegex(ValueError, "invalid retained NAT-TEST artifact"):
                    verify()

    def test_nat_test_pass_requires_each_client_to_exit_naturally(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "nat_test" / "published"
            runner_report(["--output", output])
            file = output / "result.json"
            original = file.read_bytes()
            daemon_suite.require_comparison_result(output, "nat_test", "published", 0)
            for case in ("C-to-Rust-tcp", "Rust-to-C-udp"):
                report = json.loads(original)
                report["cases"][case]["commands"][-1].update(timed_out=True, exit_code=-signal.SIGKILL)
                file.write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, "did not exit naturally"):
                    daemon_suite.require_comparison_result(output, "nat_test", "published", 0)

    def test_an_old_blocker_result_cannot_satisfy_a_new_run(self):
        with tempfile.TemporaryDirectory() as directory:
            args, owners = comparison_inputs(Path(directory))
            output = args.output / "nat_test" / args.origin
            runner_report(["--output", output], code=1, status="blocked", kind="official-c-nat-test-direct",
                          blockers=["nat-test-c-client-exit"])
            with (patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke,
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(daemon_suite.compare(args, owners), 1)
            self.assertTrue(all(output not in call.args[0] for call in invoke.call_args_list))

    def test_ci_compares_only_outputs_reported_by_this_cargo_invocation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stale = root / "target/debug/gnunet-resolver"
            stale.parent.mkdir(parents=True)
            stale.touch()
            current = root / "unusual build directory"
            args, owners = comparison_inputs(root, missing={stale.name}, statistics="")
            args.origin = "published"
            args.retain_evidence = True
            with patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(daemon_suite.compare(args, owners), 1)
            reports = {path.parent.parent.name: json.loads(path.read_bytes()) for path in args.output.rglob("result.json")}
            self.assertIn("bin-gnunet-resolver.jsonl", reports["resolver"]["failure"])
            self.assertIn("STATISTICS", reports["arm"]["failure"])
            self.assertIn("STATISTICS", reports["gns"]["failure"])
            calls = [call.args[0] for call in invoke.call_args_list]
            launched = {argv[argv.index("--output") + 1].parent.name: argv for argv in calls}
            self.assertEqual(launched.keys(),
                             daemon_suite.PROFILES.keys() - daemon_suite.GNS_LOCAL_PROFILES
                             - {"resolver", "arm", "arm_activation", "gns"})
            self.assertIn(current / "gnunet-service-nat", launched["nat_test"])
            self.assertIn(current / "native-core-probe", launched["core"])
            self.assertIn(current / "peerstore-client", launched["peerstore"])
            self.assertIn("--capture-linux-images", launched["core"])
            self.assertIn("--capture-linux-images", launched["datastore"])
            self.assertIn("--capture-linux-images", launched["namecache"])
            self.assertIn("--capture-linux-images", launched["namestore"])
            self.assertIn("--capture-linux-images", launched["nat"])
            self.assertIn("--capture-linux-images", launched[NAT_IPV6])
            self.assertIn("--capture-linux-images", launched["nat_test"])
            argv = launched[NAT_IPV6]
            self.assertEqual(argv[argv.index("--comparison-profile") + 1], NAT_IPV6)
            self.assertIn("--capture-linux-images", launched["peerstore"])
            self.assertIn("--capture-linux-images", launched["pils"])
            for profile, argv in launched.items():
                self.assertEqual(argv[argv.index("--expect-origin") + 1], args.origin)
                if profile in ("core", "datastore", "dht", "fs_metadata", "namecache", "namestore", "nat", NAT_IPV6,
                               "nat_test", PEER_TCP, PEER_UDP, "peerstore", "pils"):
                    for role, target in daemon_suite.roles(profile).items():
                        flag = (role.replace("--rust-", "--") if profile == "core" else role) + "-build-log"
                        self.assertEqual(argv[argv.index(flag) + 1], target.log(args.build_logs).resolve())
                else:
                    self.assertFalse(any(str(arg).endswith("-build-log") for arg in argv))

    def test_core_client_requires_the_example_from_its_workspace_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args, owners = comparison_inputs(root, missing={"native-core-probe"})
            target = daemon_suite.Target("example", "native-core-probe")
            with target.log(args.build_logs).open("w") as stream:
                for kind, manifest in (("bin", owners[target][0].manifest), ("example", root / "foreign" / "Cargo.toml")):
                    stream.write("\n" + json.dumps({"reason": "compiler-artifact", "profile": {"test": False},
                                                    "target": {"kind": [kind], "name": target.name},
                                                    "manifest_path": str(manifest), "executable": "untrusted"}))
                stream.write('\n{"reason":"build-finished","success":true}\n')
            with (patch.object(daemon_suite.subprocess, "run", side_effect=runner_report) as invoke,
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(daemon_suite.compare(args, owners), 1)
            report = json.loads((args.output / "core" / args.origin / "result.json").read_bytes())
            self.assertIn("expected one Cargo example artifact", report["failure"])
            self.assertEqual(invoke.call_count, len(daemon_suite.PROFILES.keys() - daemon_suite.GNS_LOCAL_PROFILES
                                                    - {"core"}))


if __name__ == "__main__":
    unittest.main()
