"""Stage and identify the signed GNU release tree used by a reference build."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import stat
import subprocess
import tarfile
import tempfile

from reference.policy import published_target


def stream_hash(stream):
    value = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        value.update(chunk)
    return value.hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return stream_hash(stream)


def file_ref(path):
    return {"path": str(path), "sha256": file_hash(path)}


def member_name(member, root):
    path = PurePosixPath(member.name)
    if (not path.parts or path.parts[0] != root or ".." in path.parts
            or path.as_posix() != member.name):
        raise ValueError("release archive entry is outside its canonical root: " + member.name)
    if member.issym():
        link = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), member.linkname))
        if link != root and not link.startswith(root + "/"):
            raise ValueError("release archive symbolic link escapes its root: " + member.name)
    elif not (member.isdir() or member.isreg()):
        raise ValueError("unsupported release archive entry: " + member.name)
    return path.relative_to(root).as_posix()


def archive_tree(archive, root):
    entries = {}
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            name = member_name(member, root)
            if name in entries:
                raise ValueError("duplicate release archive entry: " + member.name)
            if member.isdir():
                entries[name] = ("directory",)
            elif member.issym():
                entries[name] = ("symlink", member.linkname)
            else:
                with tar.extractfile(member) as stream:
                    entries[name] = ("file", bool(member.mode & stat.S_IXUSR), stream_hash(stream))
    return entries


def tree_digest(entries):
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def source_tree(source):
    entries = {}

    def walk(path, name):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            entries[name] = ("directory",)
            for child in path.iterdir():
                walk(child, f"{name}/{child.name}" if name != "." else child.name)
        elif stat.S_ISLNK(mode):
            entries[name] = ("symlink", os.readlink(path))
        elif stat.S_ISREG(mode):
            entries[name] = ("file", bool(mode & stat.S_IXUSR), file_hash(path))
        else:
            raise ValueError("unsupported extracted release entry: " + name)

    walk(source, ".")
    return entries


def _verify_source_inputs(source, inputs):
    release = published_target()
    if source.name != release.directory or set(inputs) != {"archive", "signature", "signing_key", "verification"}:
        raise ValueError("missing published release source or provenance inputs")
    for name, ref in inputs.items():
        if file_ref(Path(ref["path"])) != ref:
            raise ValueError("published release input changed: " + name)
    for key in ("archive", "signature"):
        if inputs[key]["sha256"] != getattr(release, key + "_sha256"):
            raise ValueError("published release input does not match policy: " + key)
    return release


def source_state(source, inputs):
    release = _verify_source_inputs(source, inputs)
    expected = archive_tree(Path(inputs["archive"]["path"]), release.directory)
    observed = source_tree(source)
    if observed != expected:
        name = next(name for name in sorted(expected.keys() | observed.keys())
                    if observed.get(name) != expected.get(name))
        raise ValueError("extracted release tree differs from signed archive: " + name)
    return dict(release.identity(), source_tree_sha256=tree_digest(expected))


def source_unchanged(source, inputs, verified_state):
    """Recheck the extraction and publication files against an already verified source."""
    release = _verify_source_inputs(source, inputs)
    return dict(release.identity(), source_tree_sha256=tree_digest(source_tree(source))) == verified_state


def verify_signature(release, archive, signature, key, log):
    with tempfile.TemporaryDirectory(prefix="keyring-", dir=log.parent) as home:
        keyring = Path(home) / "release.gpg"
        subprocess.run(["gpg", "--no-options", "--batch", "--homedir", home, "--dearmor",
                        "--output", str(keyring), str(key)], check=True, timeout=30, stdin=subprocess.DEVNULL)
        result = subprocess.run(["gpgv", "--homedir", home, "--keyring", str(keyring), "--status-fd", "1",
                                 str(signature), str(archive)], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    log.write_bytes(result.stdout + result.stderr)
    signatures = [line.split() for line in result.stdout.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG ")]
    if (result.returncode or len(signatures) != 1 or len(signatures[0]) != 12
            or signatures[0][-1] != release.signer_fingerprint.encode("ascii")):
        raise ValueError("published release signature is not valid for the policy's signing key")


def verify_recorded_signature(inputs):
    """Check the recorded inputs again without modifying the producer's log."""
    with tempfile.TemporaryDirectory(prefix="gnunet-signature-") as temporary:
        verify_signature(published_target(), Path(inputs["archive"]["path"]), Path(inputs["signature"]["path"]),
                         Path(inputs["signing_key"]["path"]), Path(temporary) / "signature.log")


def stage(inputs, output):
    release = published_target()
    if not hasattr(tarfile, "data_filter"):
        raise ValueError("published release extraction requires Python with tarfile.data_filter")
    publication = output / "publication"
    publication.mkdir(mode=0o700)
    archive = publication / (release.directory + ".tar.gz")
    signature = archive.with_suffix(archive.suffix + ".sig")
    key = publication / "release-key.asc"
    log = publication / "signature.log"
    for path in (archive, signature, key):
        shutil.copyfile(inputs / path.name, path)
    for path, expected in ((archive, release.archive_sha256), (signature, release.signature_sha256)):
        if file_hash(path) != expected:
            raise ValueError("published release input does not match policy: " + path.name)
    verify_signature(release, archive, signature, key, log)

    def release_filter(member, destination):
        member_name(member, release.directory)
        return tarfile.data_filter(member, destination)

    extraction = output / "source"
    extraction.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(extraction, filter=release_filter)
    return extraction / release.directory, {
        name: file_ref(path) for name, path in
        (("archive", archive), ("signature", signature), ("signing_key", key), ("verification", log))
    }
