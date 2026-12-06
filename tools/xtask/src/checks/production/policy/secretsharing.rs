//! Threshold arithmetic, distributed generation and the installed service.

use super::{ProductionBoundary, TargetScope};

const MATH: &str = "gnunet-secretsharing";
const ALLOC: &str = "gnunet-secretsharing/alloc";
const FAIR: &str = "gnunet-secretsharing/fair";
const PAILLIER: &str = "gnunet-paillier";
const PRIMITIVES: &[&str] = &["gnunet-eddsa", "sha2", "crypto-bigint"];
const DECRYPT: &str = "gnunet-secretsharing-decrypt-host";
const KEYGEN: &str = "gnunet-secretsharing-keygen-host";
const HOST: &str = "gnunet-secretsharing-host";
const SERVICE: &str = "gnunet-service-secretsharing";
const OTHER_ALGORITHMS: &[&str] = &[
    "gnunet-crypto",
    "gnunet-session-crypto",
    "aes",
    "ctr",
    "salsa20",
    "poly1305",
];

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    SELECTIONS.iter().flat_map(|&selection| {
        [
            selection,
            ProductionBoundary {
                requires: &[],
                excludes: OTHER_ALGORITHMS,
                ..selection
            },
        ]
    })
}

const fn facade(
    feature: &'static str,
    requires: &'static [&'static str],
    excludes: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new("gnunet", requires, excludes).with_features(feature)
}

const SELECTIONS: &[ProductionBoundary] = &[
    ProductionBoundary::new(MATH, PRIMITIVES, &[PAILLIER]).on(TargetScope::All),
    ProductionBoundary::new(MATH, &[PAILLIER], &[])
        .with_features("fair")
        .on(TargetScope::All),
    ProductionBoundary::new(KEYGEN, &[FAIR, "gnunet-consensus-client-host"], &[]),
    ProductionBoundary::new(
        DECRYPT,
        &[ALLOC, "gnunet-consensus-client-host"],
        &[FAIR, PAILLIER],
    ),
    facade(
        "secretsharing",
        &[MATH],
        &[ALLOC, FAIR, PAILLIER, HOST, DECRYPT, KEYGEN],
    )
    .on(TargetScope::All),
    facade(
        "secretsharing-alloc",
        &[ALLOC],
        &[FAIR, PAILLIER, HOST, DECRYPT, KEYGEN],
    )
    .on(TargetScope::All),
    facade(
        "secretsharing-fair",
        &[FAIR, PAILLIER],
        &[ALLOC, HOST, DECRYPT, KEYGEN],
    )
    .on(TargetScope::All),
    facade(
        "official-secretsharing-server",
        &[HOST, DECRYPT, ALLOC],
        &[FAIR, PAILLIER, KEYGEN],
    ),
    facade(
        "official-secretsharing-decrypt",
        &[DECRYPT, ALLOC],
        &[FAIR, PAILLIER, KEYGEN, HOST],
    ),
    facade(
        "official-secretsharing-keygen",
        &[KEYGEN, ALLOC, FAIR, PAILLIER],
        &[DECRYPT, HOST],
    ),
    facade(
        "official-secretsharing-client",
        &["gnunet-secretsharing-client-host"],
        &[
            HOST,
            DECRYPT,
            KEYGEN,
            "gnunet-consensus-client-host",
            MATH,
            PAILLIER,
        ],
    ),
    ProductionBoundary::new(
        "gnunet-paillier",
        &["gnunet-types", "crypto-bigint/zeroize", "zeroize"],
        &["gnunet-crypto", "gnunet-wire"],
    ),
    ProductionBoundary::new(
        SERVICE,
        &[HOST, DECRYPT],
        &[
            PAILLIER,
            KEYGEN,
            "gnunet-gnsrecord",
            "gnunet-consensus-host",
            "gnunet-set-client-host",
            "gnunet-set-host",
            "gnunet-cadet-host",
        ],
    ),
];
