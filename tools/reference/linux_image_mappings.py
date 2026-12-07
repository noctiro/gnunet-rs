"""Validate the mapped-file inventory of a captured Linux process image."""

from pathlib import PurePosixPath
import re

from .linux_image_contract import IMAGE_COUNT


STORE = "runtime-images"
DIGEST = re.compile(r"[0-9a-f]{64}")


def absolute_path(value):
    if not isinstance(value, str) or "\0" in value:
        return False
    path = PurePosixPath(value)
    return path.anchor == "/" and ".." not in path.parts and path.as_posix() == value


def snapshot_mappings(snapshot, actor, *, retained=True):
    """Return the original mapped paths and content digests after checking the inventory."""
    if not isinstance(snapshot, dict) or not absolute_path(actor.get("path")):
        raise ValueError("invalid Linux process image snapshot")
    rows = snapshot.get("mapped_files")
    if not isinstance(rows, list) or not 0 < len(rows) <= IMAGE_COUNT:
        raise ValueError("missing or excessive Linux process image mappings")
    seen = set()
    mappings, dependencies = [], {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or row.keys() != {"mapped_path", "artifact", "device", "inode"}:
            raise ValueError("invalid Linux process image mapping")
        mapped, ref, device, inode = (row[key] for key in ("mapped_path", "artifact", "device", "inode"))
        digest = ref.get("sha256") if isinstance(ref, dict) else None
        expected = {"path": f"{STORE}/{digest}", "sha256": digest} if retained else {"sha256": digest}
        if (not absolute_path(mapped) or not isinstance(digest, str) or not DIGEST.fullmatch(digest)
                or ref != expected
                or not isinstance(device, list) or len(device) != 2
                or any(type(part) is not int or part < 0 for part in device)
                or type(inode) is not int or inode <= 0):
            raise ValueError("invalid Linux process image mapping")
        identity = (*device, inode)
        if identity in seen:
            raise ValueError("repeated Linux process image identity")
        seen.add(identity)
        if index:
            dependencies[ref.get("path", mapped)] = digest
        elif mapped != actor["path"] or digest != actor.get("sha256") or ref != snapshot.get("binary"):
            raise ValueError("Linux process did not map the declared executable")
        mappings.append((mapped, ref))
    if dependencies != snapshot.get("loaded_files"):
        raise ValueError("Linux process dependency inventory differs from its mappings")
    return mappings
