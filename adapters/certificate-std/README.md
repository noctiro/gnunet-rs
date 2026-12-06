# Local X.509 credentials

`gnunet-certificate-host` generates P-256 keys with the operating system RNG
and signs certificates using caller-supplied `rcgen::CertificateParams`.
The [proxy CA command](../../apps/gnunet-gns-proxy-setup-ca/README.md) owns
validity, CA constraints, PEM publication and trust-store selection.
The `files` feature publishes matching transport credentials. The
[certificate command](../../apps/gnunet-transport-certificate-creation/README.md)
rotates PEM pairs; HTTP/3 uses the same publisher when either file is missing.
Raw QUIC initializes DER pairs only when both files are absent. Each native
publication returns the generated TLS inputs and directory sync observations.

## Key ownership

`P256Key::self_signed_with` borrows the original key. `pkcs8` exports it in a
zeroizing document; `into_signing_key` transfers it without an export. QUIC
and the GNS proxy use the [TLS adapter](../rustls-provider/README.md) to bind
that same key to a rustls endpoint.
