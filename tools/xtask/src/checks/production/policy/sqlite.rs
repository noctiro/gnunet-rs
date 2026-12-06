//! Durable SQLite connection ownership and driver selection.

use super::{ProductionBoundary, postgres};

pub(super) const HOST: &str = "gnunet-sqlite-host";
pub(super) const DRIVER: &str = "rusqlite";
pub(super) const BUNDLED: &str = "rusqlite/bundled";
pub(super) const SYS: &str = "libsqlite3-sys";
pub(super) const DURABLE: &[&str] = &[HOST, BUNDLED, SYS];
pub(super) const WITHOUT_SQLITE: &[&str] = &[HOST, DRIVER, SYS];
pub(super) const WITHOUT_SQL: &[&str] =
    &[postgres::CONNECTION, postgres::DRIVER, HOST, DRIVER, SYS];

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::only_direct(HOST, &["gnunet-native", "gnunet-types", DRIVER]),
    ProductionBoundary::new(
        HOST,
        &[BUNDLED, SYS, "rusqlite/cache", "rusqlite/limits"],
        &["gnunet-service-runtime", "tokio", postgres::CONNECTION],
    ),
];
