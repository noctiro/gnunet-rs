"""Configure an isolated peer and verify reported GNUnet public identities."""
import base64
import os
import secrets

from .base32 import GNUNET_BASE32, TO_RFC4648


def unix_service_options(path):
    # The official C client reads HOSTNAME even when port zero disables TCP.
    return {"UNIXPATH": path, "PORT": 0, "HOSTNAME": "localhost", "START_ON_DEMAND": "NO",
            "UNIX_MATCH_UID": "YES", "UNIX_MATCH_GID": "NO"}


def write_peer_config(config, runtime, key, services, extra=None):
    """Configure a private peer with named Unix listeners and no TCP ports."""
    sections = {"PATHS": {"GNUNET_HOME": runtime, "GNUNET_USER_RUNTIME_DIR": runtime},
                "PEER": {"PRIVATE_KEY": key}}
    for name in services:
        sections[name] = unix_service_options(runtime / (name + ".sock"))
    for name, values in (extra or {}).items():
        sections.setdefault(name, {}).update(values)
    with config.open("w", encoding="utf-8") as stream:
        for name, settings in sections.items():
            stream.write(f"[{name}]\n")
            for option, value in settings.items():
                stream.write(f"{option} = {value}\n")
            stream.write("\n")


def create_peer_key(path):
    master = secrets.token_bytes(32)
    write_peer_key(path, master)
    return master


def write_peer_key(path, master):
    """Write exactly one 32-byte peer seed into a fresh private file."""
    if len(master) != 32:
        raise ValueError("expected a 32-byte peer seed")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(master)


def parse_peer_line(observed):
    """Decode exactly one canonical, nonzero GNUnet public identity and newline."""
    if len(observed) != 53 or not observed.endswith(b"\n"):
        raise ValueError("expected one GNUnet peer identity line")
    peer = observed[:-1]
    if peer.translate(None, GNUNET_BASE32):
        raise ValueError("invalid GNUnet peer identity alphabet")
    encoded = peer.translate(TO_RFC4648) + b"===="
    identity = base64.b32decode(encoded)
    if not any(identity) or base64.b32encode(identity) != encoded:
        raise ValueError("zero or noncanonical GNUnet peer identity")
    return peer, identity.hex().encode("ascii")


def read_peer(harness, binary, options, *, env=None):
    logs = harness.command_logs("pils-identity", [binary, *options, "-1"], env=env)
    with logs.stdout.open("rb") as stream:
        identity = parse_peer_line(stream.read(54))
    harness.check("one-canonical-pils-identity", True)
    return identity
