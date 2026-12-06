//! Database drivers are selected by the standalone DHT daemon.

use super::{
    ProductionBoundary, TargetScope,
    crypto::{RECORD_PAYLOAD_FEATURES, SYMMETRIC_PRIMITIVES},
    postgres, sqlite,
};

const CORE: &str = "gnunet-dht";
pub(super) const HOST: &str = "gnunet-dht-service-host";
pub(super) const DAEMON: &str = "gnunet-service-dht";
const SQLITE_CACHE: &[&str] = &[sqlite::BUNDLED, sqlite::SYS];
const HOST_STARTUP: &str = "gnunet-dht-service-host/startup";
const HOST_PROGRAM: &str = "gnunet-dht-service-host/program";
// DHT verifies blocks and stores opaque records with every cache backend.
const VERIFY_BLOCKS: ProductionBoundary = ProductionBoundary::new(
    DAEMON,
    &["gnunet-dht/builtin-blocks", "argon2"],
    RECORD_PAYLOAD_FEATURES,
);
// PostgreSQL may also bring in these primitives through its TLS provider.
const WITHOUT_SYMMETRIC_PRIMITIVES: ProductionBoundary =
    ProductionBoundary::new(DAEMON, &[], SYMMETRIC_PRIMITIVES);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new(CORE, &[], sqlite::WITHOUT_SQL).on(TargetScope::All),
    ProductionBoundary::new(CORE, &[], sqlite::WITHOUT_SQL)
        .with_features("alloc")
        .on(TargetScope::All),
    ProductionBoundary::new(CORE, &[], sqlite::WITHOUT_SQL)
        .with_features("builtin-blocks")
        .on(TargetScope::All),
    ProductionBoundary::new(CORE, &[], sqlite::WITHOUT_SQL)
        .with_features("shared-frame")
        .on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQL).on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQL)
        .with_features("startup")
        .on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQL).with_features("program"),
    ProductionBoundary::new(
        HOST,
        &[HOST_STARTUP, postgres::CONNECTION, postgres::DRIVER],
        &[HOST_PROGRAM, sqlite::HOST, sqlite::DRIVER, sqlite::SYS],
    )
    .with_features("postgres"),
    ProductionBoundary::new(
        HOST,
        &[HOST_STARTUP, sqlite::BUNDLED, sqlite::SYS],
        &[
            HOST_PROGRAM,
            postgres::CONNECTION,
            postgres::DRIVER,
            sqlite::HOST,
        ],
    )
    .with_features("sqlite"),
    ProductionBoundary::new(
        DAEMON,
        &[
            postgres::CONNECTION,
            postgres::DRIVER,
            sqlite::BUNDLED,
            sqlite::SYS,
        ],
        &[sqlite::HOST],
    )
    .expect_features(HOST, &["postgres", "program", "sqlite", "startup"]),
    VERIFY_BLOCKS,
    ProductionBoundary::new(
        DAEMON,
        &[postgres::CONNECTION, postgres::DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres")
    .expect_features(HOST, &["postgres", "program", "startup"]),
    VERIFY_BLOCKS.with_features("postgres"),
    ProductionBoundary::new(
        DAEMON,
        SQLITE_CACHE,
        &[postgres::CONNECTION, postgres::DRIVER, sqlite::HOST],
    )
    .with_features("sqlite")
    .expect_features(HOST, &["program", "sqlite", "startup"]),
    VERIFY_BLOCKS.with_features("sqlite"),
    WITHOUT_SYMMETRIC_PRIMITIVES.with_features("sqlite"),
    ProductionBoundary::new(DAEMON, &[], sqlite::WITHOUT_SQL)
        .with_features("")
        .expect_features(HOST, &["program", "startup"]),
    VERIFY_BLOCKS.with_features(""),
    WITHOUT_SYMMETRIC_PRIMITIVES.with_features(""),
];
