//! DATASTORE IPC and independently selected local storage backends.

use super::{
    ProductionBoundary, TargetScope,
    postgres::{CONNECTION, DRIVER, WITHOUT_POSTGRES},
    sqlite,
};

const HOST: &str = "gnunet-datastore-host";
const BACKEND: &str = "gnunet-datastore-host/backend";
const CLIENT: &str = "gnunet-datastore-host/client";
const SERVER: &str = "gnunet-datastore-host/server";
const POSTGRES: &str = "gnunet-datastore-host/postgres";
const SQLITE: &str = "gnunet-datastore-host/sqlite";
const DAEMON: &str = "gnunet-service-datastore";
const BACKEND_ISOLATION: &[&str] = &[
    "gnunet-client-host",
    "gnunet-service-runtime",
    CLIENT,
    SERVER,
];
const FILE_STORAGE_EXCLUDES: &[&str] = &[
    "gnunet-client",
    "gnunet-client-host",
    "gnunet-crypto",
    "gnunet-service-runtime",
    "tokio",
];
const IPC_ONLY: ProductionBoundary = ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQL);
const DAEMON_SERVER: ProductionBoundary =
    ProductionBoundary::new(DAEMON, &[BACKEND, SERVER], &[CLIENT]);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new(HOST, &[], FILE_STORAGE_EXCLUDES),
    ProductionBoundary::new(HOST, &["sha2"], FILE_STORAGE_EXCLUDES).with_features("backend"),
    IPC_ONLY,
    IPC_ONLY.with_features("backend"),
    IPC_ONLY.with_features("client"),
    IPC_ONLY.with_features("server"),
    ProductionBoundary::new(
        HOST,
        &["gnunet-client-host"],
        &["gnunet-datastore", BACKEND],
    )
    .with_features("client"),
    ProductionBoundary::new(
        HOST,
        &["gnunet-datastore/alloc", "gnunet-service-runtime"],
        &["gnunet-client-host", BACKEND],
    )
    .with_features("server"),
    ProductionBoundary::new(HOST, &[BACKEND, CONNECTION, DRIVER], BACKEND_ISOLATION)
        .with_features("postgres"),
    ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQLITE).with_features("postgres"),
    ProductionBoundary::new(HOST, sqlite::DURABLE, BACKEND_ISOLATION).with_features("sqlite"),
    ProductionBoundary::new(HOST, &[BACKEND], WITHOUT_POSTGRES).with_features("sqlite"),
    DAEMON_SERVER,
    DAEMON_SERVER.with_features(""),
    DAEMON_SERVER.with_features("postgres"),
    DAEMON_SERVER.with_features("sqlite"),
    ProductionBoundary::new(DAEMON, &[POSTGRES, SQLITE, CONNECTION, DRIVER], &[]),
    ProductionBoundary::new(DAEMON, sqlite::DURABLE, &[]),
    ProductionBoundary::new(DAEMON, &[], sqlite::WITHOUT_SQL).with_features(""),
    ProductionBoundary::new(
        DAEMON,
        &[POSTGRES, CONNECTION, DRIVER],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("postgres"),
    ProductionBoundary::new(DAEMON, &[SQLITE], WITHOUT_POSTGRES).with_features("sqlite"),
    ProductionBoundary::new(DAEMON, sqlite::DURABLE, &[]).with_features("sqlite"),
    ProductionBoundary::new("gnunet-datastore-command", &[CLIENT], sqlite::WITHOUT_SQL),
    ProductionBoundary::new("gnunet", &[CLIENT], sqlite::WITHOUT_SQL)
        .with_features("official-datastore"),
    ProductionBoundary::new("gnunet", &[BACKEND], sqlite::WITHOUT_SQL)
        .with_features("official-datastore-backend"),
    ProductionBoundary::new("gnunet", &[SERVER], sqlite::WITHOUT_SQL)
        .with_features("official-datastore-server"),
    ProductionBoundary::new("gnunet-node", &[], sqlite::WITHOUT_SQL).on(TargetScope::All),
];
