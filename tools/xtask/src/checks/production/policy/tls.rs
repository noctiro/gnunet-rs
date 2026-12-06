//! Certificate setup, TLS provider capabilities and deployed transport consumers.

use super::{ProductionBoundary, TargetScope};

const CREDENTIALS: &str = "gnunet-certificate-host";
const TRANSPORT_CREATION: &str = "gnunet-transport-certificate-creation";
const PROVIDER: &str = "gnunet-rustls-provider";
const CERTIFICATE: &str = "gnunet-rustls-provider/certificate";
const ISSUANCE: &str = "gnunet-rustls-provider/ca-issuance";
const TLS12: &str = "gnunet-rustls-provider/tls12";
const QUIC: &str = "gnunet-quic-communicator-host";
const NO_HANDSHAKE: &[&str] = &[
    PROVIDER,
    "rustls",
    "x509-parser",
    "rsa",
    "ml-kem",
    "rscrypto",
    "macula-mldsa",
    "rcgen/ring",
    "rcgen/aws_lc_rs",
];
const HTTPS: &[&str] = &[TLS12, "rustls/tls12"];
const PROXY: &[&str] = &[
    ISSUANCE,
    TLS12,
    "rustls/tls12",
    "x509-parser",
    "webpki-root-certs",
    "webpki-roots",
];

const fn quic_credentials(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        package,
        &[CERTIFICATE, CREDENTIALS],
        &[ISSUANCE, "x509-parser", "rustls/tls12", "ring", "aws-lc-rs"],
    )
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new(CREDENTIALS, &["p256", "rcgen"], NO_HANDSHAKE),
    ProductionBoundary::new(
        "gnunet-gns-proxy-setup-ca-command",
        &[CREDENTIALS, "p256", "rcgen"],
        NO_HANDSHAKE,
    ),
    ProductionBoundary::only_direct(TRANSPORT_CREATION, &[CREDENTIALS]).on(TargetScope::Desktop),
    ProductionBoundary::new(
        TRANSPORT_CREATION,
        &["gnunet-certificate-host/files"],
        NO_HANDSHAKE,
    ),
    ProductionBoundary::new(
        PROVIDER,
        &["rustls"],
        &[CREDENTIALS, "rustls/tls12", "x509-parser"],
    ),
    ProductionBoundary::new(QUIC, &["rustls"], &[PROVIDER, CREDENTIALS, "rcgen", "h3"]),
    quic_credentials(QUIC).with_features("fresh-tls"),
    quic_credentials("gnunet-communicator-quic"),
    quic_credentials("gnunet-communicator-http3"),
    ProductionBoundary::new("gnunet-communicator-quic", &[QUIC], &["h3"]),
    ProductionBoundary::new(
        "gnunet-communicator-http3",
        &[
            "gnunet-certificate-host/files",
            "gnunet-quic-communicator-host/h3-profile",
            "h3",
        ],
        &[],
    ),
    ProductionBoundary::new("gnunet-http-host", HTTPS, &[CERTIFICATE, CREDENTIALS]),
    ProductionBoundary::new("gnunet-gns-proxy-host", PROXY, &[]),
    ProductionBoundary::new("gnunet-gns-proxy-command", PROXY, &[]),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo_selection::{Features, PackageSelection};
    use crate::checks::production::{Closure, NormalEdges, tree_args};
    use crate::checks::{CheckResult, cargo_stdout};

    #[test]
    fn http3_executable_rejects_tls12_enabled_by_another_consumer() -> CheckResult<()> {
        const HTTP3: &str = "gnunet-communicator-http3";
        let rule = BOUNDARIES
            .iter()
            .find(|rule| rule.selection.package == HTTP3 && rule.excludes.contains(&"rustls/tls12"))
            .ok_or("missing HTTP/3 executable TLS boundary")?;
        // Cargo resolves both selected roots together, as in an aggregate build.
        // Check the real HTTP/3 subtree rather than the root that requested TLS 1.2.
        let mut args = tree_args("x86_64-unknown-linux-gnu", NormalEdges::Runtime);
        args.extend(rule.selection.args());
        args.extend(PackageSelection::new(PROVIDER, Features::Add(TLS12)).args());
        let trees = String::from_utf8(cargo_stdout(&args)?)?;
        let http3 = trees
            .split("\n\n")
            .find(|tree| tree.starts_with("0\tgnunet-communicator-http3 "))
            .ok_or("Cargo omitted the HTTP/3 executable")?;
        let error = Closure::parse(http3, HTTP3)?
            .validate(rule, HTTP3)
            .err()
            .ok_or("HTTP/3 accepted the unified rustls/tls12 feature")?;
        if !error
            .to_string()
            .contains("production closure reaches rustls/tls12")
        {
            return Err(error);
        }
        Ok(())
    }
}
