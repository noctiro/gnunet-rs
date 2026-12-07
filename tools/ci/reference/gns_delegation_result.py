"""Replay the retained Linux local private GNS delegation observations."""

from pathlib import Path
import re
from typing import NamedTuple

from reference.daemon_compare import gns_delegation_contract as delegation, gns_local_contract as local
from reference.daemon_compare.configuration import configuration_bytes
from reference.daemon_compare.gns_query_output import lookup_answers
from reference.daemon_compare.sqlite_witness import MAGIC

from campaign_artifacts import retained_bytes


class Call(NamedTuple):
    name: str
    actor: str
    config: str
    args: tuple[str, ...] = ()
    answer: bytes | None = None


def plan(direction, read, cache_attempts):
    """Derive exact actors and arguments from the fixture and original key transcripts."""
    client, service = local.DIRECTIONS[direction]
    actors = local.daemon_roles(direction)
    calls = [Call(name, actors[name], {"arm": "arm", "client-arm": "client_arm"}.get(name, "service"))
             for name in actors]

    def service_call(name, role, *args):
        return Call(name, service + "_" + role, "service", args)

    def store(name, zone, label, kind, value):
        return service_call(name, "namestore_cli", "-z", zone, "-a", "-n", label, "-t", kind,
                            "-V", value, "-e", local.RECORD_LIFETIME)

    parent = delegation.typed_zone_key(read("delegation-read-parent"), "EDKEY")
    children = [(child, delegation.typed_zone_key(read(child.label + "-read-key"), child.kind))
                for child in delegation.CHILDREN]
    if len({parent, *(key for _, key in children)}) != 1 + len(children):
        raise ValueError("private GNS delegation must have distinct zones")

    setup = [
        service_call("delegation-create-parent", "identity_cli", "-C", delegation.PARENT),
        service_call("delegation-read-parent", "identity_cli", "-d", "-e", delegation.PARENT, "-q"),
    ]
    for child, key in children:
        label = child.label
        setup.extend((
            service_call(label + "-create", "identity_cli", "-C", label, *child.creation_flags),
            service_call(label + "-read-key", "identity_cli", "-d", "-e", label, "-q"),
            store(label + "-store-key", delegation.PARENT, label, child.kind, key),
            store(label + "-store-leaf", label, delegation.LEAF, "A", child.address),
        ))
    def listing(name, zone, records):
        if not delegation.exact_private_listing(read(name), zone, records):
            raise ValueError("wrong private GNS listing for " + zone)
        return service_call(name, "namestore_cli", "-z", zone, "-D", "-r")

    setup.append(listing("delegation-list-parent", delegation.PARENT,
                         [(child.label, child.kind, key) for child, key in children]))
    for child, _ in children:
        setup.append(listing(child.label + "-list", child.label, [(delegation.LEAF, "A", child.address)]))
    calls[len(actors) - len(local.RESOLUTION_SERVICES):len(actors) - len(local.RESOLUTION_SERVICES)] = setup

    def query(name, side, config, authority, label, kind, answer):
        return Call(name, side + "_client", config, (
            "--raw", "-T", "3 s", "-u", f"{label}.{authority}", "-t", kind,
        ), (answer + "\n").encode("ascii") if answer else b"")

    attempts = iter(cache_attempts)
    for child, key in children:
        for prefix, authority, label, kind, answer in (
            (f"cache-{child.label}", delegation.PARENT, child.label, child.kind, key),
            (f"{child.label}-cache-{delegation.LEAF}", child.label, delegation.LEAF, "A", child.address),
        ):
            count = 0
            while count < delegation.MAX_CACHE_ATTEMPTS:
                name = next(attempts, None)
                count += 1
                if name != f"{prefix}-{count}":
                    raise ValueError("wrong order or missing original GNS cache lookup: " + prefix)
                final = bool(lookup_answers(read(name), official_c=service == "c"))
                calls.append(query(name, service, "service", authority, label, kind, answer if final else None))
                if final:
                    break
            else:
                raise ValueError("excessive private GNS cache lookup attempts: " + prefix)
    if next(attempts, None) is not None:
        raise ValueError("unexpected private GNS delegation command")
    for child, key in children:
        label = child.label
        calls.extend((
            query(label + "-key", client, "client", parent, label, child.kind, key),
            query(label + "-answer", client, "client", parent, f"{delegation.LEAF}.{label}", "A", child.address),
        ))
    return calls


def require_result(directory, direction, row, report, images):
    actors = local.daemon_roles(direction)
    commands = row["commands"]
    maximum = len(actors) + len(delegation.SETUP) + len(delegation.LOOKUPS) + (
        2 * len(delegation.CHILDREN) * delegation.MAX_CACHE_ATTEMPTS)
    if not isinstance(commands, list) or not 0 < len(commands) <= maximum:
        raise ValueError("wrong private GNS delegation command count")
    names = [command["name"] for command in commands]
    shots = [name for name in names if name not in actors]
    runtime = Path(row["runtime_root"])
    uid = row["owned_uid"]
    pids = {command["name"]: command["pid"] for command in commands}
    participants = report["participants"]
    network = report["network"]
    if (len(set(names)) != len(names) or len(set(pids.values())) != len(pids)
            or any(type(pid) is not int or pid <= 0 for pid in pids.values())
            or runtime.parent != Path("/tmp") or not runtime.name.startswith(local.RUNTIME_PREFIX)
            or type(uid) is not int or uid <= 0 or row["owned_runtime_removed"] is not True
            or participants.keys() != delegation.PARTICIPANTS
            or set(network) != {"parent_netns", "netns"} or network["parent_netns"] == network["netns"]
            or any(type(value) is not int or value <= 0 for value in network.values())):
        raise ValueError("wrong owned private GNS delegation runtime")
    if images is not None and row.get("linux_image_capture") != {
            "status": "matched", "matched": actors, "unobserved_one_shot": shots}:
        raise ValueError("wrong private GNS delegation image capture")
    configs = row["configurations"]
    checks = {check["name"]: check for check in row["checks"]}
    if (len(checks) != len(row["checks"]) or not all(check["passed"] is True for check in checks.values())
            or checks.keys() != delegation.CHECKS | {name + "-exit" for name in shots}):
        raise ValueError("wrong retained private GNS delegation checks")
    if checks["local-delegation-projection"]["observation"] != {"labels": [child.label for child in delegation.CHILDREN]}:
        raise ValueError("wrong private GNS delegation cache projection")
    for name in delegation.LOOKUPS:
        if checks[name + "-original-gns-alive"]["observation"] != {"pid": pids["gns"]}:
            raise ValueError("delegation lookup did not retain the original GNS resolver")
    db = checks["namecache-sqlite-storage"]["observation"]
    if (db.keys() != {"path", "device", "inode", "header"}
            or db["path"] != str(local.namecache_database(runtime)) or db["header"] != MAGIC.hex()
            or not isinstance(db["device"], list) or len(db["device"]) != 2
            or any(type(part) is not int or part < 0 for part in db["device"])
            or type(db["inode"]) is not int or db["inode"] <= 0
            or checks["namecache-opens-sqlite"]["observation"] != {**db, "owned_pid": pids["namecache"]}):
        raise ValueError("delegation cache is not bound to the original SQLite owner")

    helper = Path(participants["rust_helper"]["path"])
    config_root = Path(commands[0]["argv"][2]).parent
    if (not helper.is_absolute() or not config_root.is_absolute() or ".." in config_root.parts
            or config_root.name != direction
            or {role: ref["path"] for role, ref in configs.items()} != local.CONFIGURATIONS):
        raise ValueError("unbound private GNS delegation configurations")
    expected = local.local_configuration_sections(runtime, c_service=local.DIRECTIONS[direction][1] == "c",
                                                     rust_helper=helper)
    for role, ref in configs.items():
        raw = retained_bytes(directory, ref["path"], ref["sha256"], 16 * 1024, "GNS delegation configuration")
        if raw != configuration_bytes(expected[role]):
            raise ValueError("changed private GNS delegation configuration: " + role)

    transcripts = {}
    for index, command in enumerate(commands, 1):
        if command["name"] not in shots:
            continue
        name = f"{index:02d}-{command['name']}"
        for channel in ("stdout", "stderr"):
            if command[channel] != f"{name}.{channel}":
                raise ValueError("unbound private GNS delegation transcript: " + name)
            raw = retained_bytes(directory, command[channel], command[channel + "_sha256"], 16 * 1024,
                                 "GNS delegation transcript")
            if channel == "stdout":
                transcripts[command["name"]] = raw

    attempts = shots[len(delegation.SETUP):-len(delegation.LOOKUPS)]
    calls = plan(direction, transcripts.__getitem__, attempts)
    if [call.name for call in calls] != names:
        raise ValueError("wrong original private GNS delegation command sequence")
    for call, command in zip(calls, commands, strict=True):
        name, actor, config, args, answer = call
        daemon = name in actors
        participant = participants[actor]
        program = Path(participant["path"])
        argv = [str(program), "-c", str(config_root / configs[config]["path"]), "-L", "ERROR", *args]
        if (not program.is_absolute() or ".." in program.parts
                or not re.fullmatch(r"[0-9a-f]{64}", participant["sha256"])
                or command["argv"] != argv or command["configuration"] != configs[config]
                or command["one_shot"] is not (not daemon) or command["diagnostic"] is not False
                or command["owned_process_group"] is not True
                or type(command["exit_code"]) is not int or command["exit_code"] != 0
                or (command.get("stop_signal") != "SIGTERM" or "timed_out" in command if daemon else
                    command.get("timed_out") is not False or "stop_signal" in command)
                or any(field in command for field in ("launch_failure", "interrupted", "forced_kill", "forced_cleanup",
                                                       "deferred_signals", "inherited_fds", "stdin"))):
            raise ValueError("invalid private GNS delegation process: " + name)
        if daemon:
            if checks[name + "-owns-listener"]["observation"] != {"pid": pids[name], "uid": uid}:
                raise ValueError("changed private GNS delegation daemon: " + name)
            if images is not None:
                before, after = (command[phase] for phase in local.IMAGE_PHASES)
                if before != after or before["argv"] != argv:
                    raise ValueError("changed private GNS delegation daemon image: " + name)
                images.require_snapshot(before, participant)
        elif answer is not None and lookup_answers(transcripts[name], official_c=actor == "c_client") != answer:
            raise ValueError("wrong exact private GNS delegation answer: " + name)
