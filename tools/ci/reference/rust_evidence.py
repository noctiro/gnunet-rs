"""Build receipts for native Rust actors in reviewed daemon comparisons."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from typing import NamedTuple

from reference.daemon_compare.gns_local_contract import PROFILE as GNS_LOCAL
from reference.daemon_compare.nat_contract import PROFILE as NAT
from reference.daemon_compare.peer_topology import Transport
from reference.published_source import file_ref as hashed_file_ref


class Profile(NamedTuple):
    directory: str
    receipt: str
    build_kind: str
    single_actor: bool = False

    def build_path(self, logs):
        return Path(logs) / self.directory / "build-result.json"


PROFILES = {
    "arm": Profile("arm-explicit-lifecycle", "arm_lifecycle_receipt", "local-arm-lifecycle-rust-build"),
    "arm_activation": Profile("arm-activation", "arm_activation_receipt", "local-arm-activation-rust-build"),
    "core": Profile("core-local-self", "core_self_receipt", "local-core-self-rust-build"),
    "datastore": Profile("datastore-sqlite-backup", "datastore_receipt", "local-datastore-sqlite-rust-build"),
    "dht": Profile("dht-sqlite-temporary", "dht_sqlite_receipt", "local-dht-sqlite-temporary-rust-build"),
    GNS_LOCAL: Profile("gns-local-lookup", "gns_local_receipt", "local-gns-lookup-rust-build"),
    "namecache": Profile("namecache-sqlite-recovery", "namecache_receipt", "local-namecache-sqlite-rust-build"),
    "namestore": Profile("namestore-sqlite-recovery", "namestore_receipt", "local-namestore-sqlite-rust-build"),
    NAT: Profile("nat-manual-ipv4", "nat_registration_receipt", "local-nat-manual-ipv4-rust-build"),
    "nat_test": Profile("nat-test-direct", "nat_test_receipt", "local-nat-test-direct-rust-build"),
    **{transport.profile: Profile(f"peer-{transport}", f"{transport.profile}_receipt",
                                  f"local-peer-{transport}-rust-build")
       for transport in (Transport.TCP, Transport.UDP)},
    "peerstore": Profile("peerstore-sqlite-recovery", "peerstore_receipt", "local-peerstore-sqlite-rust-build"),
    "pils": Profile("pils-operations", "pils_receipt", "local-pils-operations-rust-build"),
    "fs_directory_scanner": Profile(
        "fs-directory-scanner", "fs_directory_scanner_receipt",
        "local-fs-directory-scanner-rust-build", single_actor=True),
    "fs_metadata": Profile(
        "fs-publication-metadata", "fs_publication_metadata_receipt",
        "local-fs-publication-metadata-rust-build"),
}


def file_ref(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular build artifact: {path}")
    return hashed_file_ref(path)


@dataclass(frozen=True)
class NativeBuildSession:
    """Compiler and lockfile shared by all actors of one reviewed build."""

    host: dict
    env: dict
    compiler_info: bytes
    lockfile: dict

    @classmethod
    def capture(cls, root):
        host = {"system": platform.system(), "machine": platform.machine()}
        rustc = shutil.which("rustc")
        if host["system"] != "Linux" or rustc is None:
            raise ValueError("reviewed builds require the installed Linux Rust compiler")
        lockfile = file_ref(root / "Cargo.lock")
        env = os.environ | {"RUSTC": rustc, "RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": ""}
        info = subprocess.run([rustc, "-vV"], cwd=root, env=env, capture_output=True, check=True, timeout=15)
        return cls(host, env, info.stdout, lockfile)

    @staticmethod
    def actor(command, binary, target_dir):
        if binary.is_symlink() or not binary.resolve(strict=True).is_relative_to(target_dir):
            raise ValueError("reviewed binary escaped the Cargo target directory")
        with binary.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("reviewed builds require a native Linux executable")
        return {"argv": command, "binary": file_ref(binary)}

    def check_lockfile(self, root):
        if self.lockfile != file_ref(root / "Cargo.lock"):
            raise ValueError("reviewed inputs changed during the Rust build")


class Receipt:
    """Project one profile's reviewed inputs and roles onto compiled actors."""

    def __init__(self, spec, logs, roles):
        if not roles or (spec.single_actor and len(roles) != 1):
            raise ValueError(f"invalid Rust role count for {spec.directory}")
        self.spec = spec
        self.roles = roles
        self.path = spec.build_path(logs)
        self.compiler = self.path.with_name("rustc-info.txt")
        if self.path.parent.is_symlink():
            raise ValueError(f"expected a private reviewed build directory: {self.path.parent}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.unlink(missing_ok=True)
        self.compiler.unlink(missing_ok=True)

    def write(self, session, source, records):
        revision, inputs = source
        if inputs.get("Cargo.lock") != session.lockfile["sha256"]:
            raise ValueError("reviewed profile does not bind the session lockfile")
        actors = {role: records[target] for role, target in self.roles.items()}
        with self.compiler.open("xb") as stream:
            stream.write(session.compiler_info)
        common = {"schema": 1, "kind": self.spec.build_kind, "exit_code": 0, "host": session.host,
                  "source_revision": revision, "source_inputs": inputs, "compiler": file_ref(self.compiler),
                  "lockfile": session.lockfile}
        fields = next(iter(actors.values())) if self.spec.single_actor else {"actors": actors}
        with tempfile.TemporaryDirectory(dir=self.path.parent) as staging:
            staged = Path(staging) / self.path.name
            staged.write_text(json.dumps(common | fields, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            staged.replace(self.path)
