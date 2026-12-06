"""Read the current upstream identity selected by the compatibility policy."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


POLICY = Path(__file__).resolve().parents[2] / "spec/gnunet/compatibility-policy.json"


def reference_target(path=POLICY):
    """Return the validated release tag and commit of the active reference."""
    target = json.loads(path.read_text(encoding="utf-8"))["reference_target"]
    release, revision = target["release"], target["revision"]
    if not isinstance(release, str) or re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", release) is None:
        raise ValueError("expected a GNUnet release tag in the compatibility policy")
    if not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("expected an exact Git commit in the compatibility policy")
    return release, revision


@dataclass(frozen=True)
class PublishedRelease:
    version: str
    archive: str
    archive_sha256: str
    signature: str
    signature_sha256: str
    signing_key: str
    signer_fingerprint: str

    @property
    def directory(self):
        return "gnunet-" + self.version

    def identity(self):
        return {"kind": "signed-gnu-release", "version": self.version,
                "archive_sha256": self.archive_sha256, "signature_sha256": self.signature_sha256,
                "signer_fingerprint": self.signer_fingerprint}


def published_target(path=POLICY):
    """Return the immutable package and signer selected by the policy."""
    target = json.loads(path.read_text(encoding="utf-8"))["published_release"]
    release = PublishedRelease(**{name: target[name] for name in PublishedRelease.__annotations__})
    for value, pattern in ((release.version, r"[0-9]+\.[0-9]+\.[0-9]+"),
                           (release.archive_sha256, r"[0-9a-f]{64}"),
                           (release.signature_sha256, r"[0-9a-f]{64}"),
                           (release.signer_fingerprint, r"[0-9A-F]{40}")):
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            raise ValueError("invalid published GNUnet release identity")
    for url in (release.archive, release.signature, release.signing_key):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("published GNUnet inputs require HTTPS URLs")
    return release
