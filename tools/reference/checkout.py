#!/usr/bin/env python3
"""Fetch a clean, detached checkout of the selected official GNUnet source."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reference.policy import reference_target

GIT_HOST = "git.gnunet.org"
HTTPS = f"https://{GIT_HOST}/"
REPOSITORY = HTTPS + "gnunet.git"


def checkout(directory, *, revision=None, submodules=False):
    if revision is None:
        release, revision = reference_target()
        fetched = f"refs/tags/{release}"
        refspec = f"{fetched}:{fetched}"
    else:
        if not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
            raise ValueError("--revision must be a full 40-digit hexadecimal Git commit")
        refspec = revision = revision.lower()
        fetched = "FETCH_HEAD"

    # A caller inside a Git hook may have its own index, worktree or object store.
    local_environment = subprocess.check_output(["git", "rev-parse", "--local-env-vars"], text=True).splitlines()
    env = os.environ.copy()
    for name in local_environment:
        env.pop(name, None)

    def git(*args, capture=False):
        return subprocess.run(["git", *args], cwd=directory, check=True,
                              stdout=subprocess.PIPE if capture else None, env=env).stdout

    directory.mkdir(mode=0o700)
    try:
        git("init", "--quiet")
        git("remote", "add", "origin", REPOSITORY)
        git("fetch", "--depth=1", "--no-tags", "origin", refspec)
        commit = git("rev-parse", "--verify", fetched + "^{commit}", capture=True).decode().strip()
        if commit != revision:
            raise ValueError(f"{fetched} resolves to {commit}; expected {revision}")
        git("checkout", "--detach", revision)
        if submodules:
            git("-c", f"url.{HTTPS}.insteadOf=git://{GIT_HOST}/",
                "submodule", "update", "--init", "--recursive", "--checkout")
        if git("status", "--porcelain", "-z", "--untracked-files=all", "--ignore-submodules=none", capture=True):
            raise ValueError("official source checkout is not clean")
    except BaseException:
        shutil.rmtree(directory)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new destination under an existing directory")
    parser.add_argument("--revision", help="use an independent commit pin instead of the policy release")
    parser.add_argument("--submodules", action="store_true", help="also check out the recorded submodule commits")
    args = parser.parse_args()
    try:
        checkout(args.directory, revision=args.revision, submodules=args.submodules)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
