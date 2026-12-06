//! Runtime, process startup and supervision at their public entry points.

use super::{Platform, ProductionBoundary, TargetScope, UNIX_DESKTOP, WINDOWS};

const RUNTIME_ONLY: &[&str] = &[
    "gnunet-service-startup",
    "gnunet-windows-service-supervisor",
    "gnunet-program-host",
    "gnunet-service-runtime/named-pipe",
    "gnunet-service-runtime/child-stdio",
    "gnunet-service-runtime/process",
    "gnunet-service-runtime/signals",
    "tokio/process",
    "tokio/signal",
];

const fn facade(
    feature: &'static str,
    requires: &'static [&'static str],
    excludes: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new("gnunet", requires, excludes).with_features(feature)
}

const SUPERVISOR: &[&str] = &[
    "gnunet-service-startup/supervisor",
    "gnunet-service-runtime/process",
];
const DETACH: &[&str] = &[
    "gnunet-windows-service-supervisor",
    "gnunet-service-startup/supervisor",
    "gnunet-service-runtime/process",
];
const STDIO: &str = "gnunet-service-runtime/child-stdio";
const CHILD_PIPE: &[&str] = &["gnunet-service-runtime/named-pipe"];
const LINUX: TargetScope = TargetScope::Platforms(&[Platform::Linux]);
const NETJAIL: &[&str] = &["nix/sched"];

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new("gnunet-native", &[], NETJAIL).on(LINUX),
    ProductionBoundary::new("gnunet-testbed-host", NETJAIL, &[]).on(LINUX),
    ProductionBoundary::new("gnunet-testbed-tool", NETJAIL, &[]).on(LINUX),
    ProductionBoundary::new("gnunet-testbed-host", &[], NETJAIL)
        .on(TargetScope::DesktopExcept(Platform::Linux)),
    ProductionBoundary::new("gnunet-sqlite-host", &[], NETJAIL).on(LINUX),
    ProductionBoundary::new("gnunet-postgres-host", &[], NETJAIL).on(LINUX),
    facade(
        "official-service",
        &["gnunet-service-runtime"],
        RUNTIME_ONLY,
    ),
    facade("official-core", &["gnunet-core-host"], RUNTIME_ONLY),
    facade(
        "official-transport-ipc",
        &["gnunet-transport-ipc-host"],
        RUNTIME_ONLY,
    ),
    facade(
        "official-tcp",
        &["gnunet-tcp-communicator-host"],
        RUNTIME_ONLY,
    ),
    facade(
        "official-service-startup",
        &["gnunet-service-startup", "gnunet-service-runtime/signals"],
        &["gnunet-program-host"],
    ),
    facade("official-service-startup", &[], DETACH),
    facade("official-service-startup", &[], CHILD_PIPE).on(UNIX_DESKTOP),
    facade("official-service-startup", CHILD_PIPE, &[]).on(WINDOWS),
    facade(
        "official-windows-service-supervisor",
        DETACH,
        &["gnunet-program-host"],
    )
    .on(WINDOWS),
    facade("official-windows-service-supervisor", &[], RUNTIME_ONLY).on(UNIX_DESKTOP),
    ProductionBoundary::new(
        "gnunet-service-runtime",
        CHILD_PIPE,
        &[
            STDIO,
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/signals",
            "tokio/process",
            "tokio/signal",
        ],
    )
    .with_features("named-pipe")
    .on(WINDOWS),
    ProductionBoundary::new(
        "gnunet-service-runtime",
        &[STDIO],
        &[
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/named-pipe",
            "gnunet-service-runtime/signals",
            "tokio/process",
            "tokio/signal",
        ],
    )
    .with_features("child-stdio")
    .on(WINDOWS),
    ProductionBoundary::new(
        "gnunet-service-runtime",
        &["gnunet-service-runtime/process", STDIO],
        CHILD_PIPE,
    )
    .with_features("process")
    .on(WINDOWS),
    facade(
        "official-program",
        &[
            "gnunet-program-host/resolver-broker",
            "gnunet-program-host/parent-stop",
            "gnunet-program-host/output",
            "gnunet-program-host/service-runtime",
        ],
        &[],
    ),
    facade(
        "official-arm-control",
        &["gnunet-arm-client-host", "gnunet-service-runtime/process"],
        &["gnunet-program-host", "gnunet-arm-service-host"],
    ),
    facade("official-arm-control", &[], &["gnunet-service-startup"]).on(UNIX_DESKTOP),
    facade("official-arm-control", SUPERVISOR, &[]).on(WINDOWS),
    facade(
        "official-arm-server",
        &["gnunet-arm-service-host/service", "gnunet-service-startup"],
        &["gnunet-arm-client-host"],
    ),
    facade("official-arm-server", SUPERVISOR, &[]).on(WINDOWS),
    facade("official-program", DETACH, &[]).on(WINDOWS),
    facade("official-program", &[], DETACH).on(UNIX_DESKTOP),
    ProductionBoundary::new(
        "gnunet-program-host",
        &["gnunet-program-host/service-ready"],
        &["gnunet-program-host/output"],
    )
    .with_features("service-runtime"),
    ProductionBoundary::new("gnunet-program-host", DETACH, &[])
        .with_features("service-runtime")
        .on(WINDOWS),
    ProductionBoundary::new("gnunet-program-host", &["gnunet-service-startup"], DETACH)
        .with_features("service-runtime")
        .on(UNIX_DESKTOP),
    ProductionBoundary::new(
        "gnunet-program-host",
        &["gnunet-service-runtime/signals"],
        &[
            "gnunet-service-startup",
            "gnunet-service-runtime/process",
            "gnunet-resolver-broker",
            "tokio/process",
        ],
    )
    .with_features("output"),
    ProductionBoundary::new(
        "gnunet-program-host",
        &[
            "gnunet-resolver-broker",
            "gnunet-program-host/runtime-clock",
        ],
        &[
            "gnunet-service-startup",
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/signals",
            "tokio/signal",
            "tokio/process",
        ],
    )
    .with_features("resolver-broker"),
    ProductionBoundary::new(
        "gnunet-program-host",
        &["gnunet-service-startup"],
        &[
            "gnunet-resolver-broker",
            "gnunet-program-host/service-runtime",
            "gnunet-service-startup/supervisor",
            "gnunet-service-runtime/process",
        ],
    )
    .with_features("parent-stop"),
    ProductionBoundary::new(
        "gnunet-program-host",
        &[
            "gnunet-service-startup",
            "gnunet-service-runtime/signals",
            "tokio/time",
        ],
        &[
            "gnunet-program-host/service-runtime",
            "gnunet-program-host/runtime-clock",
            "gnunet-program-host/runtime",
            "gnunet-program-host/output",
            "gnunet-resolver-broker",
            "gnunet-windows-service-supervisor",
            "gnunet-service-startup/supervisor",
            "gnunet-service-runtime/process",
            "tokio/process",
        ],
    )
    .with_features("service-ready"),
];
