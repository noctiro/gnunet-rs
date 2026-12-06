"""Validate the OpenHarmony device lifecycle from the command and HiLog captures."""

import hashlib
import re
import shlex

from hap import ABILITY, BUNDLE, HAP_NAME, MODULE
from provenance import read_small_file

DEVICE_SCHEMA = 3
DEVICE_KIND = "openharmony-sdk-device-lifecycle"
DEVICE_RECEIPT = "device.json"
DEVICE_LOG = "openharmony-device.log"
PEER_PROFILES = ("listening", "listening", "outbound-tcp")
TAG = "GnunetConsumer"
MAX_HILOG_BYTES = 64 * 1024
MAX_COMMAND_LOG_BYTES = 512 * 1024
BUNDLE_LIST = ("shell", "bm", "dump", "-a")
BUNDLE_INFO = ("shell", "bm", "dump", "-n", BUNDLE)
START = ("shell", "aa", "start", "-a", ABILITY, "-b", BUNDLE, "-m", MODULE, "--ps", "gnunetProbe")
STOP = ("shell", "aa", "force-stop", BUNDLE)
STARTED = "start ability successfully."
STOPPED = "force stop process successfully."
INSTALL = ("install", HAP_NAME)
UNINSTALL = ("uninstall", BUNDLE)
ACCOUNT = re.compile(r"ID: [0-9]+:")
LOG_PREFIX = re.compile(
    rf"^ *([0-9]{{1,10}})\.[0-9]{{3}} +([1-9][0-9]{{0,9}}) +[0-9]+ +[EI] "
    rf"[A-Z][0-9A-Fa-f]+/{TAG}: (?:\[[0-9a-f]+(?:, [0-9a-f]+, [0-9a-f]+)?\] )?"
)


def valid_target(target):
    return (isinstance(target, str) and target != "any" and not target.startswith("-")
            and re.fullmatch(r"[A-Za-z0-9_.:/%\[\]-]+", target) is not None)


def start_args(token, profile):
    return (*START, f"{token}:{profile}")


def hilog_args(token):
    return ("shell", "hilog", "-T", TAG, "-e", token, "-z", "8", "-v", "monotonic")


def hilog_name(stage):
    return f"openharmony-device-hilog-{stage}.log"


def expect_reply(reply, expected):
    if reply.strip() != expected:
        raise RuntimeError(f"Device did not report {expected!r}: {reply!r}")


def package_result(reply, command):
    # hdc reports the bundle manager outcome independently of its exit status.
    marker = re.compile(rf"^\[Info\]App {command} path:.* msg:{command} bundle successfully\.$")
    if not any(marker.fullmatch(line) for line in reply.splitlines()):
        raise RuntimeError(f"hdc did not confirm the consumer {command}")


def launch_record(raw, token, profile):
    if len(raw) > MAX_HILOG_BYTES:
        raise ValueError("OpenHarmony HiLog capture exceeds the size limit")
    text = raw.decode("utf-8", errors="replace")
    if text.startswith(("[Fail]", "Error ", "error:")):
        raise RuntimeError(f"Could not read the consumer's HiLog: {text}")
    prefix = f"GNUNET_LIFECYCLE {token} "
    messages = [(header, line[header.end():].removeprefix(prefix)) for line in text.splitlines()
                if (header := LOG_PREFIX.match(line)) and line[header.end():].startswith(prefix)]
    if not messages:
        return None
    if len(messages) != 1:
        raise RuntimeError("Consumer emitted multiple receipts for the same launch")
    header, status = messages[0]
    if status.startswith("FAIL "):
        raise RuntimeError(f"Consumer launch failed: {status.removeprefix('FAIL ')}")
    port = r"([0-9]{1,5})"
    ok = re.fullmatch(rf"OK {re.escape(profile)} ([0-9a-f]{{64}}) {port} {port} {port}", status)
    if not ok or ok[1] == "0" * 64:
        raise ValueError("Consumer launch returned an invalid profile or peer identity")
    ports = (int(ok[2]), int(ok[3]), int(ok[4]))
    valid_ports = all(0 < number <= 65535 for number in ports) if profile == "listening" else not any(ports)
    if not valid_ports:
        raise ValueError(f"Consumer launch returned invalid listener ports for {profile}")
    return {
        "token": token, "profile": profile, "pid": int(header[2]), "peer": ok[1],
        # HiLog prints monotonic seconds with a wall-clock fraction.
        "device_boot_seconds": int(header[1]),
        "tcp_port": ports[0], "udp_port": ports[1], "udp_ipv6_port": ports[2],
    }


def command_trace(raw, target):
    args, lines = None, []
    for line in raw.decode("utf-8").splitlines():
        if line.startswith("$ "):
            if args is not None:
                yield args, "\n".join(lines)
            executable, option, key, *arguments = shlex.split(line[2:])
            if not executable or (option, key) != ("-t", target):
                raise ValueError("OpenHarmony command targets another device")
            args, lines = tuple(arguments), []
        elif args is not None:
            lines.append(line)
    if args is not None:
        yield args, "\n".join(lines)


def device_evidence(directory, target):
    files = {}

    def read(name, limit):
        raw = read_small_file(directory / name, limit)
        files[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        return raw

    trace = iter(command_trace(read(DEVICE_LOG, MAX_COMMAND_LOG_BYTES), target))

    def reply(expected):
        args, output = next(trace, (None, None))
        if args != expected:
            raise ValueError(f"Expected OpenHarmony command {expected!r}, found {args!r}")
        return output

    account, _, installed = reply(BUNDLE_LIST).partition("\n")
    if not ACCOUNT.fullmatch(account) or installed != "absent":
        raise ValueError("The original device account did not report a fresh installation")
    package_result(reply(INSTALL), "install")
    expect_reply(reply(BUNDLE_LIST), f"{account}\npresent")
    expect_reply(reply(BUNDLE_INFO), "release")

    launches = []
    for stage, profile in enumerate(PEER_PROFILES, 1):
        args, start_reply = next(trace, ((), ""))
        if len(args) != len(START) + 1 or args[:-1] != START:
            raise ValueError(f"Missing OpenHarmony launch {stage}")
        token, _, selected = args[-1].partition(":")
        if not re.fullmatch(r"[0-9a-f]{32}", token) or selected != profile:
            raise ValueError(f"Invalid OpenHarmony launch token or profile at stage {stage}")
        expect_reply(start_reply, STARTED)
        query = hilog_args(token)
        command, stop_reply = next(trace, (None, None))
        if command != query:
            raise ValueError(f"Missing OpenHarmony HiLog query for launch {stage}")
        while command == query:
            command, stop_reply = next(trace, (None, None))
        if command != STOP:
            raise ValueError(f"Missing OpenHarmony force-stop for launch {stage}")
        expect_reply(stop_reply, STOPPED)
        launch = launch_record(read(hilog_name(stage), MAX_HILOG_BYTES), token, profile)
        if launch is None:
            raise ValueError(f"No matching raw HiLog receipt for launch {stage}")
        if launches and launch["device_boot_seconds"] < launches[-1]["device_boot_seconds"]:
            raise ValueError("OpenHarmony launch moved backwards in device boot time")
        launches.append(launch)

    expect_reply(reply(BUNDLE_LIST), f"{account}\npresent")
    package_result(reply(UNINSTALL), "uninstall")
    expect_reply(reply(BUNDLE_LIST), f"{account}\nabsent")
    if next(trace, None) is not None:
        raise ValueError("Unexpected command after OpenHarmony consumer cleanup")
    for field in ("pid", "token"):
        if len({launch[field] for launch in launches}) != len(launches):
            raise ValueError(f"An OpenHarmony launch reused a previous {field}")
    if len({launch["peer"] for launch in launches}) != 1:
        raise ValueError("An OpenHarmony restart changed GNUnet's peer identity")
    return {"bundle": BUNDLE, "provisioning": "release", "launches": launches}, files


def device_receipt(directory, target, revision, consumer_sha256, unsigned, signed):
    lifecycle, evidence = device_evidence(directory, target)
    return {
        "schema": DEVICE_SCHEMA,
        "kind": DEVICE_KIND,
        "source_revision": revision,
        "consumer_receipt_sha256": consumer_sha256,
        "unsigned_hap": unsigned,
        "signed_hap": signed,
        "device": target,
        "lifecycle": lifecycle,
        "evidence": evidence,
    }
