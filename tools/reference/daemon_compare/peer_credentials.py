"""Prepare one private TLS credential pair for the official raw QUIC profile."""

import os
from pathlib import Path
import shutil

from .peer_topology import QUIC_CREDENTIALS
from .processes import artifact


def prepare_quic_credentials(harness, root, output, label, env):
    openssl = shutil.which("openssl", path=os.defpath)
    if openssl is None:
        raise ValueError("the raw QUIC comparison requires OpenSSL")
    executable = Path(openssl).resolve(strict=True)
    key, cert = (root / QUIC_CREDENTIALS[name] for name in ("KEY_FILE", "CERT_FILE"))
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    harness.command_logs(f"{label}-tls-key", [executable, "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:prime256v1", "-out", key], env=env)
    harness.command_logs(f"{label}-tls-cert", [executable, "req", "-new", "-x509", "-sha256", "-days", "1",
                                                "-subj", "/CN=gnunet-loopback", "-key", key, "-out", cert], env=env)
    if not key.stat().st_size or key.stat().st_mode & 0o077 or not cert.stat().st_size:
        raise ValueError("the raw QUIC fixture requires its original private key and nonempty certificate")
    public = output / f"{label}-quic.crt"
    shutil.copyfile(cert, public)
    return {"algorithm": "P-256", "public_certificate": artifact(public, output), "generator": str(executable)}
