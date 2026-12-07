"""Prepare the pinned Gradle ZIP for Android SDK builds and CI caches."""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from sdk_profile import read_profile


@dataclass(frozen=True)
class GradleDistribution:
    version: str
    sha256: str

    @property
    def archive_name(self):
        return f"gradle-{self.sha256}.zip"

    def _matches(self, path):
        with path.open("rb") as archive:
            return hashlib.file_digest(archive, "sha256").hexdigest() == self.sha256

    def prepare(self, output):
        output.mkdir(parents=True, exist_ok=True)
        archive = output / self.archive_name
        if not archive.is_symlink() and archive.is_file() and self._matches(archive):
            return archive
        with TemporaryDirectory(prefix="gradle-download.", dir=output) as tmp:
            download = Path(tmp) / self.archive_name
            subprocess.run([
                "curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3",
                "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
                "--max-time", "120", "--retry-max-time", "300",
                f"https://services.gradle.org/distributions/gradle-{self.version}-bin.zip",
                "-o", download,
            ], check=True)
            if not self._matches(download):
                raise ValueError("Gradle distribution checksum mismatch")
            download.replace(archive)
        return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--archive-name", action="store_true")
    command.add_argument("--prepare", type=Path, metavar="DIRECTORY")
    args = parser.parse_args()
    try:
        settings, _ = read_profile()
        distribution = GradleDistribution(settings["gradleVersion"], settings["gradleSha256"])
        print(distribution.archive_name if args.archive_name else distribution.prepare(args.prepare.resolve()))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Android Gradle distribution: {error}\n")


if __name__ == "__main__":
    main()
