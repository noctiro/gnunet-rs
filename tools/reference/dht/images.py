"""Qualify the original daemon images of a DHT comparison."""

from daemon_compare.dht_contract import dht_daemon_roles
from daemon_compare.inputs import verify_digests


def qualify_images(output, row, participants, direction):
    expected = dht_daemon_roles(direction)
    matched, retained = {}, {}
    for command in row["commands"]:
        name = command["name"]
        if name not in expected:
            continue
        if name in matched:
            raise ValueError(f"duplicate DHT image observation: {name}")
        role = expected[name]
        actor = participants[role]
        ready, final = (command.get(phase, {}) for phase in ("ready_images", "pre_stop_images"))
        if "binary" not in ready or ready != final:
            reason = ready.get("unavailable") or final.get("unavailable") or "missing or changed mappings"
            raise ValueError(f"DHT {name} image capture incomplete: {reason}")
        if (command["one_shot"] or command["argv"][0] != actor["path"]
                or ready.get("argv") != command["argv"] or ready["binary"]["sha256"] != actor["sha256"]):
            raise ValueError(f"DHT {name} mapped a different executable")
        binary, *mappings = ready["mapped_files"]
        loaded = {entry["artifact"]["path"]: entry["artifact"]["sha256"] for entry in mappings}
        if (binary["artifact"] != ready["binary"] or binary["mapped_path"] != actor["path"]
                or loaded != ready["loaded_files"]):
            raise ValueError(f"DHT {name} mapped-file inventory differs from retained executable files")
        for path, digest in {**loaded, ready["binary"]["path"]: ready["binary"]["sha256"]}.items():
            if retained.setdefault(output / path, digest) != digest:
                raise ValueError(f"conflicting retained DHT image: {path}")
        matched[name] = role
    if matched != expected:
        raise ValueError("missing original or restarted DHT actor images")
    verify_digests(retained)
    row["linux_image_capture"] = {"status": "matched", "matched": matched}
