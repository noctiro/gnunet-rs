//! NAMECACHE database support is selected independently of the public IPC API.

use super::{ProductionBoundary, TargetScope, postgres, sqlite};

const HOST: &str = "gnunet-namecache-host";
const DAEMON: &str = "gnunet-service-namecache";
const CLIENT: &str = "gnunet-namecache-client-host";
const HOST_POSTGRES: &str = "gnunet-namecache-host/postgres";
const HOST_SQLITE: &str = "gnunet-namecache-host/sqlite";
const DAEMON_SQLITE: ProductionBoundary = ProductionBoundary::new(DAEMON, sqlite::DURABLE, &[]);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new("gnunet-namecache", &[], sqlite::WITHOUT_SQL).on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQL),
    ProductionBoundary::new(
        HOST,
        &[postgres::CONNECTION, postgres::DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(HOST, sqlite::DURABLE, postgres::WITHOUT_POSTGRES)
        .with_features("sqlite"),
    ProductionBoundary::new(
        DAEMON,
        &[
            HOST_POSTGRES,
            HOST_SQLITE,
            postgres::CONNECTION,
            postgres::DRIVER,
        ],
        &[],
    ),
    DAEMON_SQLITE,
    DAEMON_SQLITE.with_features("sqlite"),
    ProductionBoundary::new(DAEMON, &[HOST_SQLITE], postgres::WITHOUT_POSTGRES)
        .with_features("sqlite"),
    ProductionBoundary::new(
        DAEMON,
        &[HOST_POSTGRES, postgres::CONNECTION, postgres::DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(DAEMON, &[HOST], sqlite::WITHOUT_SQL).with_features(""),
    ProductionBoundary::new(CLIENT, &[], sqlite::WITHOUT_SQL),
    ProductionBoundary::new("gnunet-namecache-cli", &[CLIENT], sqlite::WITHOUT_SQL),
    ProductionBoundary::new("gnunet", &[CLIENT], sqlite::WITHOUT_SQL)
        .with_features("official-namecache-client"),
    ProductionBoundary::new("gnunet", &[HOST], sqlite::WITHOUT_SQL)
        .with_features("official-namecache-server"),
];
