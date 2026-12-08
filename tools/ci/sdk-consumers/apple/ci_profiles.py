"""Apple SDK consumer profiles shared by workflow planning, verification and replay."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess


FIXTURE = Path(__file__).resolve().parent
SDK_BUILDER = FIXTURE.parents[3] / "platform/apple/build-sdk.sh"
NODE_ARCHIVE = "GNUnetNode.zip"
WATCH_ARCHIVE = "GNUnetGNSClient.zip"


@dataclass(frozen=True)
class Profile:
    id: str
    family: str
    native_arch: str | None
    runner: str
    xcode: str
    label: str

    @property
    def archive(self):
        return WATCH_ARCHIVE if self.family == "watchos" else NODE_ARCHIVE

    def link_keys(self, node_profiles, watch_keys):
        if self.family == "watchos":
            return watch_keys
        keys = []
        for profile, arch, _, _, family in node_profiles:
            if family != self.family or (self.native_arch and arch != self.native_arch):
                continue
            keys.append((profile, arch))
            if profile == "macosx":
                keys.append(("macos-system-extension", arch))
        return keys


def link_profiles():
    rows = subprocess.check_output(
        ["sh", SDK_BUILDER, "--all-platforms", "--link-profiles"], text=True,
    ).splitlines()
    watch = (FIXTURE / "watch-profiles.tsv").read_text(encoding="utf-8").splitlines()
    return [row.split() for row in rows], [tuple(row.split("\t")[:2]) for row in watch]


def read_profiles():
    profiles = {}
    for line in (FIXTURE / "ci-profiles.tsv").read_text(encoding="utf-8").splitlines():
        name, family, arch, runner, xcode, label = line.split("\t")
        native_arch = None if arch == "-" else arch
        if name in profiles or not all((name, family, arch, runner, label)):
            raise ValueError(f"Invalid Apple SDK CI profile: {name!r}")
        if xcode not in {"pinned", "image"}:
            raise ValueError(f"Apple SDK CI profile {name!r} must select pinned or image Xcode")
        if (family == "mac") != (native_arch is not None):
            raise ValueError(f"Apple SDK CI profile {name!r} must specify an architecture only for native Mac jobs")
        profiles[name] = Profile(name, family, native_arch, runner, xcode, label)
    return profiles


def workflow_plan(profiles):
    node, watch = link_profiles()
    expected = {(name, arch) for name, arch, *_ in node}
    expected.update(("macos-system-extension", arch) for name, arch, *_ in node if name == "macosx")
    expected.update(watch)
    covered = set()
    node_jobs = []
    watch_job = None
    for profile in profiles.values():
        keys = set(profile.link_keys(node, watch))
        if not keys or covered & keys:
            raise ValueError(f"Missing or repeated Apple SDK links for {profile.id}")
        covered.update(keys)
        job = {"id": profile.id, "name": profile.label, "runner": profile.runner, "xcode": profile.xcode}
        if profile.family == "watchos":
            watch_job = {**job, "archive": profile.archive}
        else:
            node_jobs.append(job)
    if covered != expected:
        raise ValueError(f"Apple SDK CI does not cover all package slices: {sorted(expected - covered)}")
    if not node_jobs or watch_job is None:
        raise ValueError("Apple SDK CI requires node consumers and a standalone watchOS consumer")
    return {"node": {"archive": NODE_ARCHIVE, "matrix": {"include": node_jobs}}, "watch": watch_job}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", nargs="?", help="print one profile's family and native architecture")
    args = parser.parse_args()
    try:
        profiles = read_profiles()
        if args.profile:
            profile = profiles[args.profile]
            print(profile.family, profile.native_arch or "-")
        else:
            print(json.dumps(workflow_plan(profiles), separators=(",", ":")))
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Apple SDK CI profiles: {error}\n")


if __name__ == "__main__":
    main()
