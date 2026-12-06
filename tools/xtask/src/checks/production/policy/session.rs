//! Operations selected by direct session-crypto consumers in their production graphs.

use super::{ProductionBoundary, TargetScope};

use crate::profiles::{SESSION_CRYPTO as SESSION, SESSION_OPERATIONS};
const EXCHANGE: &[&str] = &["exchange", "kdf"];
const HPKE: &[&str] = &["aead", "exchange", "hpke", "kdf"];
const TUNNEL: &[&str] = &["aead", "exchange", "kdf"];

const fn operations(root: &'static str, features: &'static [&'static str]) -> ProductionBoundary {
    ProductionBoundary::features_of(root, SESSION, features)
}

const PILS: ProductionBoundary =
    operations("gnunet-pils", EXCHANGE).with_features("active-identity");
const CADET: ProductionBoundary = operations("gnunet-cadet", TUNNEL);
const TCP_OPS: &[&str] = &["elligator", "exchange", "kdf", "tcp"];
const UDP_OPS: &[&str] = &["elligator", "exchange", "gcm", "kdf", "udp"];
const CAKE_OPS: &[&str] = &["aead", "cake", "exchange", "kdf", "transcript"];
const TCP: ProductionBoundary = operations("gnunet-tcp-communicator-core", TCP_OPS);
const UDP: ProductionBoundary = operations("gnunet-udp-communicator-core", UDP_OPS);
const FS: ProductionBoundary = operations("gnunet-fs", &["aead"]);
const CORE: ProductionBoundary = operations("gnunet-core", CAKE_OPS);
const DV: ProductionBoundary = operations("gnunet-transport-dv-crypto", TUNNEL);

const fn without_general_crypto(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(package, &[], &["gnunet-crypto"]).on(TargetScope::Combined)
}

const fn deployed(
    root: &'static str,
    features: &'static [&'static str],
    excludes: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary {
        excludes,
        ..operations(root, features).on(TargetScope::Desktop)
    }
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::inactive(SESSION, TargetScope::Combined),
    PILS,
    PILS.with_features("local-key"),
    PILS.with_features("service"),
    operations("gnunet-pils", &["kdf"]).with_features("derivation"),
    operations("gnunet-pils-host", &["kdf"]).with_features("derivation"),
    operations("gnunet-ecc-command", EXCHANGE),
    FS,
    FS.with_features("alloc"),
    CORE,
    CORE.with_features("alloc"),
    ProductionBoundary::new("gnunet-cadet", &[], &[SESSION]).on(TargetScope::Combined),
    CADET.with_features("peer-engine"),
    CADET.with_features("shared-frame"),
    DV,
    DV.with_features("alloc"),
    TCP,
    TCP.with_features("alloc"),
    UDP,
    UDP.with_features("alloc"),
    operations(
        "gnunet-messenger",
        &["aead", "exchange", "hpke", "kdf", "transcript"],
    ),
    operations("gnunet", HPKE).with_features("session-hpke"),
    operations("gnunet-cli", HPKE)
        .with_features("identity")
        .on(TargetScope::Desktop),
    operations("gnunet", SESSION_OPERATIONS).with_features("session-crypto"),
    deployed(
        "gnunet-communicator-tcp",
        TCP_OPS,
        &["gnunet-crypto", "salsa20", "chacha20", "ghash", "poly1305"],
    ),
    deployed(
        "gnunet-communicator-udp",
        UDP_OPS,
        &["gnunet-crypto", "salsa20", "chacha20", "poly1305"],
    ),
    deployed(
        "gnunet-service-core",
        CAKE_OPS,
        &["gnunet-crypto", "salsa20", "aes", "ghash"],
    ),
    deployed(
        "gnunet-transport-dv-runtime-host",
        TUNNEL,
        &["gnunet-crypto", "salsa20", "ghash"],
    ),
    without_general_crypto("gnunet-transport").with_features("alloc"),
    without_general_crypto("gnunet-core").with_features("alloc"),
    without_general_crypto("gnunet-cadet").with_features("shared-frame"),
    without_general_crypto("gnunet-transport-dv-crypto").with_features("alloc"),
    without_general_crypto("gnunet-tcp-communicator-host"),
    without_general_crypto("gnunet-udp-communicator-core").with_features("alloc"),
    without_general_crypto("gnunet-direct-peer"),
    without_general_crypto("gnunet-ecc-command"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cargo_selection::{Features, PackageSelection},
        checks::{
            CheckResult,
            production::{Closure, NormalEdges, cargo_tree},
        },
    };

    #[test]
    fn pils_rejects_tcp_enabled_through_its_session_dependency() -> CheckResult<()> {
        let expanded = PackageSelection::new(
            "gnunet-pils",
            Features::Only("active-identity,gnunet-session-crypto/tcp"),
        );
        let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, expanded.package)?
            .validate(&PILS, "PILS")
            .err()
            .ok_or("PILS admitted the TCP stream cipher")?;
        if !error.to_string().contains(
            "gnunet-session-crypto/tcp (package path: gnunet-pils -> gnunet-session-crypto)",
        ) {
            return Err(error);
        }
        Ok(())
    }
}
