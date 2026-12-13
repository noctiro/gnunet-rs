//! Keep service startup and the STATISTICS host out of unrelated command groups.

use super::ProductionBoundary;
use crate::profiles::cli::{ForegroundChannel, GROUPS, Lifecycle, PACKAGE};

const BASE: ProductionBoundary = ProductionBoundary::new(
    PACKAGE,
    &[],
    &[
        "base16ct",
        "gnunet",
        "gnunet-client-host",
        "gnunet-statistics-host",
        "gnunet-program-host",
        "gnunet-resolver-broker",
        "gnunet-service-runtime",
        "gnunet-service-startup",
        "serde_json",
        "tokio",
    ],
)
.with_features("");

const CLIENT_RUNTIME: &[&str] = &[
    "gnunet-program-host/runtime-clock",
    "gnunet-resolver-broker",
];
const PROCESS_STARTUP: &[&str] = &[
    "gnunet-service-startup",
    "gnunet-service-runtime/process",
    "tokio/process",
];

fn endpoints(feature: &'static str, lifecycle: Lifecycle) -> ProductionBoundary {
    if matches!(lifecycle, Lifecycle::ExplicitEndpoint) {
        ProductionBoundary::new(
            PACKAGE,
            &[],
            &["gnunet-program-host", "gnunet-resolver-broker"],
        )
    } else {
        ProductionBoundary::new(PACKAGE, CLIENT_RUNTIME, &[])
    }
    .with_features(feature)
}

fn lifecycle(feature: &'static str, lifecycle: Lifecycle) -> ProductionBoundary {
    let (requires, excludes): (&[_], &[_]) = match lifecycle {
        Lifecycle::ExplicitEndpoint | Lifecycle::ConfiguredClient => (&[], PROCESS_STARTUP),
        Lifecycle::BoundedOutput => (&["gnunet-program-host/output"], PROCESS_STARTUP),
        Lifecycle::Foreground(_) => (
            &[
                "gnunet-program-host/resolver-broker",
                "gnunet-service-runtime/signals",
                "gnunet-service-startup",
            ],
            &[
                "gnunet-program-host/service-runtime",
                "gnunet-service-startup/supervisor",
                "gnunet-service-runtime/process",
                "tokio/process",
            ],
        ),
    };
    ProductionBoundary::new(PACKAGE, requires, excludes).with_features(feature)
}

fn statistics(feature: &'static str, lifecycle: Lifecycle) -> ProductionBoundary {
    let (requires, excludes): (&[_], &[_]) = match lifecycle {
        Lifecycle::Foreground(ForegroundChannel::StatisticsClient) => (
            &["gnunet-statistics-host"],
            &["gnunet-statistics-host/server"],
        ),
        _ => (&[], &["gnunet-statistics-host"]),
    };
    ProductionBoundary::new(PACKAGE, requires, excludes).with_features(feature)
}

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    std::iter::once(BASE).chain(GROUPS.iter().flat_map(|group| {
        [
            endpoints(group.feature, group.lifecycle),
            lifecycle(group.feature, group.lifecycle),
            statistics(group.feature, group.lifecycle),
        ]
    }))
}
