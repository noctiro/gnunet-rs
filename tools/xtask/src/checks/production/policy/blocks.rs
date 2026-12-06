//! BLOCK capabilities consumed by set reconciliation, DHT and DNS exit discovery.

use super::{ProductionBoundary, TargetScope};

const BLOCK: &str = "gnunet-block";
const DNS: &[&str] = &["dns"];
const PLUGINS: &[&str] = &["dns", "plugins", "revocation"];
const OWNED_PLUGINS: &[&str] = &["alloc", "dns", "plugins", "revocation"];
const VERIFY_ONLY: &[&str] = &[
    "gnunet-crypto/symmetric",
    "aes",
    "ctr",
    "salsa20",
    "poly1305",
];
const NO_REGISTRY: &[&str] = &["gnunet-crypto", "argon2", "gnunet-hello"];
const FRAMES: &[&str] = &[BLOCK, "gnunet-hash", "gnunet-eddsa", "gnunet-crypto"];
const DISCOVERY_ONLY: &[&str] = &["argon2", "gnunet-crypto", "gnunet-dht-service-host"];
const SET_HASH: &[&str] = &["gnunet-crypto", "gnunet-eddsa", "argon2"];

const fn consumes(root: &'static str, features: &'static [&'static str]) -> ProductionBoundary {
    ProductionBoundary::features_of(root, BLOCK, features)
}

const fn portable(
    root: &'static str,
    requires: &'static [&'static str],
    excludes: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new(root, requires, excludes).on(TargetScope::All)
}

const DHT: &str = "gnunet-dht";
const ROUTING: ProductionBoundary = portable(DHT, &["gnunet-hash", "gnunet-eddsa"], NO_REGISTRY);
const PT: &str = "gnunet-pt";

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    portable(
        BLOCK,
        &["sha2"],
        &["gnunet-eddsa", "gnunet-hello", "gnunet-crypto", "argon2"],
    ),
    portable(BLOCK, &["gnunet-eddsa", "gnunet-hash"], NO_REGISTRY).with_features("dns"),
    portable(
        BLOCK,
        &["gnunet-crypto/pow", "argon2"],
        &["gnunet-hello", "gnunet-block/dns"],
    )
    .with_features("revocation"),
    portable(
        BLOCK,
        &[
            "gnunet-block/dns",
            "gnunet-block/revocation",
            "gnunet-hello",
        ],
        VERIFY_ONLY,
    )
    .with_features("plugins"),
    consumes("gnunet", &[]).with_features("block"),
    consumes("gnunet", PLUGINS).with_features("block-plugins"),
    consumes("gnunet-fs", &[]),
    consumes("gnunet-fs", &[]).with_features("alloc"),
    consumes("gnunet-seti", &[]),
    consumes("gnunet-set", &[]).with_features("alloc"),
    portable("gnunet-set", &["gnunet-hash"], SET_HASH).with_features("alloc"),
    portable("gnunet-setu", &["gnunet-hash"], SET_HASH),
    portable("gnunet-setu", &["gnunet-hash"], SET_HASH).with_features("zlib"),
    consumes("gnunet-revocation", &["revocation"]),
    consumes("gnunet-revocation-host", &["revocation"]).on(TargetScope::Desktop),
    ROUTING,
    portable(DHT, &[], &[BLOCK]),
    ROUTING.with_features("alloc"),
    ROUTING.with_features("shared-frame"),
    consumes(DHT, &["alloc"]).with_features("alloc"),
    consumes(DHT, &["alloc"]).with_features("shared-frame"),
    consumes(DHT, OWNED_PLUGINS).with_features("builtin-blocks"),
    consumes("gnunet-dht-service-host", OWNED_PLUGINS),
    consumes("gnunet-service-dht", OWNED_PLUGINS).on(TargetScope::Desktop),
    ProductionBoundary::new(
        "gnunet-service-dht",
        &["gnunet-dht/builtin-blocks", "argon2"],
        VERIFY_ONLY,
    ),
    portable(PT, &["gnunet-dns", "gnunet-wire"], FRAMES),
    portable("gnunet", &[PT], FRAMES).with_features("pt"),
    consumes(PT, DNS).with_features("discovery"),
    consumes(PT, DNS).with_features("alloc"),
    consumes("gnunet", DNS).with_features("pt-discovery"),
    consumes("gnunet", DNS).with_features("pt-alloc"),
    consumes("gnunet-pt-host", DNS).on(TargetScope::Desktop),
    consumes("gnunet-daemon-pt", DNS).on(TargetScope::Desktop),
    ProductionBoundary::new("gnunet-daemon-pt", &["gnunet-pt/discovery"], DISCOVERY_ONLY),
    consumes("gnunet-daemon-exit", DNS).on(TargetScope::Desktop),
    ProductionBoundary::new(
        "gnunet-daemon-exit",
        &["gnunet-eddsa"],
        &[PT, "gnunet-crypto", "argon2"],
    ),
];
