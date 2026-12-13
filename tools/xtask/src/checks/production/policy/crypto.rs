//! Zone signatures, opaque record storage, record encryption and proof of work.

use super::{ProductionBoundary, TargetScope};

const CRYPTO: &str = "gnunet-crypto";
const RECORD: &str = "gnunet-gnscrypto";
const ZONE: &[&str] = &["zone-keys"];
const PROOF: &[&str] = &["pow"];
const REVOCATION: &[&str] = &["pow", "zone-keys"];
const ENCRYPTION: &[&str] = &["symmetric", "zone-keys"];
const PAYLOAD: &[&str] = &["payload"];
const SHARED: &[&str] = &["shared-frame"];
pub(super) const SYMMETRIC_PRIMITIVES: &[&str] = &["aes", "ctr", "salsa20", "poly1305"];
pub(super) const RECORD_PAYLOAD_FEATURES: &[&str] =
    &["gnunet-gnscrypto/payload", "gnunet-crypto/symmetric"];

const fn crypto(root: &'static str, features: &'static [&'static str]) -> ProductionBoundary {
    ProductionBoundary::features_of(root, CRYPTO, features)
}

const fn record(root: &'static str, features: &'static [&'static str]) -> ProductionBoundary {
    ProductionBoundary::features_of(root, RECORD, features)
}

const fn excludes(root: &'static str, capabilities: &'static [&'static str]) -> ProductionBoundary {
    ProductionBoundary::new(root, &[], capabilities).on(TargetScope::Combined)
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    excludes(
        CRYPTO,
        &[
            "crypto-bigint",
            "argon2",
            "aes",
            "ctr",
            "salsa20",
            "poly1305",
        ],
    ),
    ProductionBoundary::new(CRYPTO, &["crypto-bigint"], SYMMETRIC_PRIMITIVES)
        .with_features("zone-keys"),
    ProductionBoundary::new(CRYPTO, SYMMETRIC_PRIMITIVES, &["argon2", "crypto-bigint"])
        .with_features("symmetric"),
    ProductionBoundary::new(
        CRYPTO,
        &["argon2"],
        &["crypto-bigint", "aes", "ctr", "salsa20", "poly1305"],
    )
    .with_features("pow"),
    ProductionBoundary::inactive("gnunet-abd", TargetScope::Combined).with_features(""),
    crypto("gnunet-abd", ZONE).with_features("alloc"),
    crypto("gnunet-identity", ZONE),
    crypto("gnunet-conversation", ZONE).with_features("alloc"),
    crypto("gnunet-messenger", ZONE),
    crypto("gnunet-fs", ZONE),
    crypto("gnunet-fs-host", ZONE).on(TargetScope::Desktop),
    crypto("gnunet-fs-host", ZONE)
        .with_features("server")
        .on(TargetScope::Desktop),
    crypto("gnunet-fs-host", ZONE)
        .with_features("extraction")
        .on(TargetScope::Desktop),
    crypto("gnunet-rest", ZONE).with_features("oidc"),
    crypto("gnunet-rest-host", ZONE).on(TargetScope::Desktop),
    crypto("gnunet-rest-host", ZONE)
        .with_features("oidc")
        .on(TargetScope::Desktop),
    crypto("gnunet-block", REVOCATION).with_features("revocation"),
    crypto("gnunet-block", REVOCATION).with_features("plugins"),
    crypto("gnunet-nse", PROOF),
    crypto("gnunet-nse-host", PROOF).on(TargetScope::Desktop),
    crypto("gnunet-scrypt-command", PROOF).on(TargetScope::Desktop),
    crypto("gnunet-cli", ZONE)
        .with_features("fs")
        .on(TargetScope::Desktop),
    crypto("gnunet-cli", REVOCATION)
        .with_features("revocation")
        .on(TargetScope::Desktop),
    crypto("gnunet-zonemaster", ENCRYPTION),
    crypto("gnunet", ENCRYPTION).with_features("crypto"),
    crypto(RECORD, ZONE),
    crypto(RECORD, ZONE).with_features("alloc"),
    crypto(RECORD, ZONE).with_features("shared-frame"),
    crypto(RECORD, ENCRYPTION).with_features("payload"),
    excludes(
        RECORD,
        &["gnunet-wire", "aes", "ctr", "salsa20", "poly1305"],
    ),
    record("gnunet", &[]).with_features("gnscrypto-verify"),
    record("gnunet", PAYLOAD).with_features("gnscrypto"),
    record("gnunet-gns", PAYLOAD),
    record("gnunet-gns", &["alloc", "payload", "shared-frame"]).with_features("alloc"),
    record("gnunet-zonemaster", PAYLOAD),
    record("gnunet-zonemaster", &["alloc", "payload"]).with_features("alloc"),
    record("gnunet-namecache", &[]),
    record("gnunet-namecache", SHARED).with_features("shared-frame"),
    record("gnunet-namecache-client-host", SHARED).on(TargetScope::Desktop),
    record("gnunet-namecache-host", SHARED).on(TargetScope::Desktop),
    record("gnunet-service-namecache", SHARED).on(TargetScope::Desktop),
    excludes("gnunet-service-namecache", RECORD_PAYLOAD_FEATURES),
    ProductionBoundary::new("gnunet-service-namecache", &[], SYMMETRIC_PRIMITIVES)
        .with_features(""),
    record("gnunet", SHARED)
        .with_features("official-namecache-client")
        .on(TargetScope::Desktop),
    record("gnunet", SHARED)
        .with_features("official-namecache-server")
        .on(TargetScope::Desktop),
    record("gnunet-namecache-cli", &["payload", "shared-frame"]).on(TargetScope::Desktop),
];
