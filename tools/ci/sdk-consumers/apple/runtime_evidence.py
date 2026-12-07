"""Recheck recorded Apple simulator and Mac operations against their launch receipts."""

from pathlib import Path, PurePosixPath
import re
import shlex
from uuid import UUID

from artifacts import EvidenceFiles, LOG_BYTES, regular_file
from gns_https import ANSWERS, endpoint
from lifecycle import lifecycle_receipt
from run_native import NATIVE_PROFILES
from run_simulator import DEVICE_PREFIX, PROBE_STATE, RUNTIME_PREFIX, Probe, SIMULATOR_PLATFORMS, version


SIMCTL = ("xcrun", "simctl", "--set")
HTTPS_REQUEST = re.compile(r'^GNS HTTPS: "GET (\S+) HTTP/1\.[01]" ([0-9]{3}) -$')
LOOPBACK_ORIGIN = re.compile(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})")


def require_location(app, *parts):
    wanted = PurePosixPath(*parts)
    if app["record"]["path"] != wanted.as_posix():
        raise ValueError(f"Misplaced Apple SDK runtime record: expected {wanted}")


def simulator_transcript(path):
    commands, requests, output = [], [], None
    with regular_file(path, LOG_BYTES) as transcript:
        for raw in transcript:
            if raw.startswith(b"$ xcrun simctl "):
                args = tuple(shlex.split(raw[2:].decode("utf-8")))
                if len(args) < 5 or args[:3] != SIMCTL or not PurePosixPath(args[3]).is_absolute():
                    raise ValueError("Simulator operation did not select a private device set")
                output = []
                commands.append((args, output))
            elif raw.startswith(b"GNS HTTPS: "):
                match = HTTPS_REQUEST.fullmatch(raw.decode("utf-8").rstrip("\r\n"))
                if not match or not commands or commands[-1][0][4] != "launch":
                    raise ValueError("Unexpected GNS HTTPS transcript entry")
                requests.append((match[1], int(match[2])))
            elif raw.startswith(b"$ "):
                output = None
            elif output is not None and commands[-1][0][4] in ("create", "get_app_container"):
                output.append(raw.decode("utf-8").strip())
    return commands, requests


def simulator_runtime(files, app):
    device = app["device"]
    name, family = device["platform"], device["family"]
    require_location(app, "simulator", family.lower(), "device.json")
    profile = SIMULATOR_PLATFORMS[name]
    models = dict(profile.families)
    runtime, model = device["runtime"], device["device_type"]
    prefix = f"{RUNTIME_PREFIX}{profile.runtime_platform}-"
    if (device.get("schema") != 1 or family not in models or not model.startswith(DEVICE_PREFIX + models[family])
            or not runtime.startswith(prefix) or len(runtime) == len(prefix)):
        raise ValueError("Simulator record does not match the platform and device model")
    commands, requests = simulator_transcript(files.file(Path(app["command_log"]["path"])))
    if not commands:
        raise ValueError("Missing simulator command transcript")
    device_set, pending = commands[0][0][:4], iter(commands)

    def require(action, *prefix, remaining=0):
        argv, output = next(pending, ((), []))
        expected = (*device_set, action, *prefix)
        if len(argv) != len(expected) + remaining or argv[:len(expected)] != expected:
            raise ValueError(f"Expected simulator {action} in the original device set")
        return argv[len(expected):], output

    _, created = require("create", f"GNUnet {family}", model, runtime)
    (instance, flag), _ = require("bootstatus", remaining=2)
    if str(UUID(instance)).upper() != instance or flag != "-b":
        raise ValueError("Invalid simulator boot record")
    if instance not in {line.upper() for line in created}:
        raise ValueError("Simulator boot did not select the device created by this run")
    (installed,), _ = require("install", instance, remaining=1)
    if not PurePosixPath(installed).is_absolute() or not installed.endswith(".app"):
        raise ValueError("Expected the staged Apple consumer app")
    (bundle, scope), containers = require("get_app_container", instance, remaining=2)
    if scope != "data" or not re.fullmatch(r"[A-Za-z0-9.-]+", bundle):
        raise ValueError("Expected the original simulator application data container")
    if profile.probe is Probe.HTTPS:
        (certificate,), _ = require("keychain", instance, "add-root-cert", remaining=1)
        if not PurePosixPath(certificate).is_absolute() or device.get("operation") != "gns-https":
            raise ValueError("Missing the watch simulator's HTTPS fixture trust record")

    expected_states = {PurePosixPath(path, *PROBE_STATE)
                       for path in containers if PurePosixPath(path).is_absolute()}
    tokens, states, peers, arguments = set(), set(), set(), set()
    for launch in app["launches"]:
        (stdout, stderr, target, app_id, option, token, state, argument), _ = require("launch", remaining=8)
        if (not stdout.startswith("--stdout=") or not stderr.startswith("--stderr=")
                or (target, app_id, option) != (instance, bundle, profile.probe.option)):
            raise ValueError("Expected the original simulator application and probe")
        if token in tokens or PurePosixPath(state) not in expected_states:
            raise ValueError("Expected distinct simulator launch tokens and the original app state directory")
        tokens.add(token)
        states.add(state)
        arguments.add(argument)
        text = files.read(Path(launch["path"])).decode("utf-8")
        peer = profile.probe.validate(text, token)
        peers.add(peer)
        require("terminate", instance, bundle)

    if profile.probe is Probe.HTTPS:
        origin = LOOPBACK_ORIGIN.fullmatch(next(iter(arguments)))
        expected = [(endpoint(host), status) for host, (status, _) in ANSWERS.items()]
        if not origin or int(origin[1]) > 65535 or requests != expected:
            raise ValueError("Watch simulator did not exercise the original loopback GNS HTTPS cases")
    elif (len(states) != 1 or len(arguments) != 1 or not PurePosixPath(next(iter(arguments))).is_absolute()
          or peers != {device["peer"]} or requests):
        raise ValueError("Simulator restart changed the state directory, IPC directory or GNUnet peer identity")

    require("shutdown", instance)
    require("delete", instance)
    if next(pending, None) is not None:
        raise ValueError("Unexpected simulator command after retirement")


def native_runtime(files, app):
    host = app["host"]
    require_location(app, "native", host["profile"].lower(), "host.json")
    if host["platform"] != NATIVE_PROFILES[host["profile"]]:
        raise ValueError("Native Apple host does not match the linked application profile")
    version(host["version"])
    listening, outbound = [
        lifecycle_receipt(files.read(Path(launch["path"])).decode("utf-8"), outbound=stage == 1)
        for stage, launch in enumerate(app["launches"])
    ]
    if listening["token"] == outbound["token"]:
        raise ValueError("Native Apple relaunch reused its token")
    if {listening["peer"], outbound["peer"]} != {host["peer"]}:
        raise ValueError("Native Apple restart changed GNUnet's peer identity")


def verify_runtime_evidence(root, receipt):
    files = EvidenceFiles(root)
    for app in receipt["simulator_apps"]:
        simulator_runtime(files, app)
    for app in receipt["native_apps"]:
        native_runtime(files, app)
