//! NAMESTORE database choices and the offline tool's storage-only graph.

use super::{ProductionBoundary, TargetScope, postgres, sqlite};

const HOST: &str = "gnunet-namestore-host";
const STORAGE: &str = "gnunet-namestore-storage";
const HOST_POSTGRES: &str = "gnunet-namestore-host/postgres";
const HOST_SQLITE: &str = "gnunet-namestore-host/sqlite";
const STORAGE_POSTGRES: &str = "gnunet-namestore-storage/postgres";
const STORAGE_SQLITE: &str = "gnunet-namestore-storage/sqlite";
const DAEMON: &str = "gnunet-service-namestore";
const DBTOOL: &str = "gnunet-namestore-dbtool";
const STORAGE_EXCLUDES: &[&str] = &["gnunet-service-runtime", "gnunet-snapshot-host/worker"];
const DBTOOL_EXCLUDES: &[&str] = &[
    HOST,
    "gnunet-service-runtime",
    "gnunet-snapshot-host/worker",
];

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new("gnunet-namestore", &[], sqlite::WITHOUT_SQL).on(TargetScope::All),
    ProductionBoundary::new(STORAGE, &["gnunet-snapshot-host"], sqlite::WITHOUT_SQL),
    ProductionBoundary::new(STORAGE, &[], &["tokio"]),
    ProductionBoundary::new(
        STORAGE,
        &[postgres::CONNECTION, postgres::DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(STORAGE, &[], STORAGE_EXCLUDES).with_features("postgres"),
    ProductionBoundary::new(STORAGE, sqlite::DURABLE, postgres::WITHOUT_POSTGRES)
        .with_features("sqlite"),
    ProductionBoundary::new(STORAGE, &[], STORAGE_EXCLUDES).with_features("sqlite"),
    ProductionBoundary::new(STORAGE, &[], &["tokio"]).with_features("sqlite"),
    ProductionBoundary::new(HOST, &[STORAGE], sqlite::WITHOUT_SQL),
    ProductionBoundary::new(
        HOST,
        &[STORAGE_POSTGRES, postgres::CONNECTION, postgres::DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(
        HOST,
        &[STORAGE_SQLITE, sqlite::HOST],
        postgres::WITHOUT_POSTGRES,
    )
    .with_features("sqlite"),
    ProductionBoundary::new(
        DAEMON,
        &[HOST_POSTGRES, HOST_SQLITE, STORAGE_POSTGRES, STORAGE_SQLITE],
        &[],
    ),
    ProductionBoundary::new(
        DAEMON,
        &[HOST_SQLITE, STORAGE_SQLITE],
        postgres::WITHOUT_POSTGRES,
    )
    .with_features("sqlite"),
    ProductionBoundary::new(
        DAEMON,
        &[HOST_POSTGRES, STORAGE_POSTGRES],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(DAEMON, &[HOST], sqlite::WITHOUT_SQL).with_features(""),
    ProductionBoundary::new("gnunet", &[HOST], sqlite::WITHOUT_SQL)
        .with_features("official-namestore-server"),
    ProductionBoundary::new(
        "gnunet",
        &["gnunet-namestore-client-host"],
        sqlite::WITHOUT_SQL,
    )
    .with_features("official-namestore-client"),
    ProductionBoundary::new(
        DBTOOL,
        &[
            STORAGE_POSTGRES,
            STORAGE_SQLITE,
            "gnunet-snapshot-host",
            sqlite::HOST,
            sqlite::BUNDLED,
        ],
        DBTOOL_EXCLUDES,
    ),
    ProductionBoundary::new(
        DBTOOL,
        &[STORAGE_SQLITE, sqlite::HOST],
        postgres::WITHOUT_POSTGRES,
    )
    .with_features("sqlite"),
    ProductionBoundary::new(DBTOOL, &[], DBTOOL_EXCLUDES).with_features("sqlite"),
    ProductionBoundary::new(DBTOOL, &[], &["tokio"]).with_features("sqlite"),
    ProductionBoundary::new(DBTOOL, &[STORAGE_POSTGRES], sqlite::WITHOUT_SQLITE)
        .with_features("postgres"),
    ProductionBoundary::new(DBTOOL, &[], DBTOOL_EXCLUDES).with_features("postgres"),
    ProductionBoundary::new(DBTOOL, &[STORAGE, "gnunet-snapshot-host"], DBTOOL_EXCLUDES)
        .with_features(""),
    ProductionBoundary::new(DBTOOL, &[], sqlite::WITHOUT_SQL).with_features(""),
    ProductionBoundary::new(DBTOOL, &[], &["tokio"]).with_features(""),
];
