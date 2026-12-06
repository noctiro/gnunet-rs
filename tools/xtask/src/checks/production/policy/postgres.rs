//! SQL connection machinery belongs only to explicitly enabled storage hosts.

use super::ProductionBoundary;

pub(super) const CONNECTION: &str = "gnunet-postgres-host";
pub(super) const DRIVER: &str = "tokio-postgres";
pub(super) const WITHOUT_POSTGRES: &[&str] = &[CONNECTION, DRIVER];

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[ProductionBoundary::new(
    CONNECTION,
    &["tokio-postgres/runtime", "gnunet-rustls-provider/tls12"],
    &[
        "gnunet-datastore",
        "gnunet-dht",
        "gnunet-namecache",
        "gnunet-namestore",
        "gnunet-service-runtime",
    ],
)];
