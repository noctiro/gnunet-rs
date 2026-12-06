//! Process ownership at foreground adapter and executable entry points.

use super::{ProductionBoundary, TargetScope, UNIX_DESKTOP, WINDOWS};

const SERVICE_DRIVER: &str = "gnunet-program-host/service-runtime";
const OUTPUT: &str = "gnunet-program-host/output";
const CLOCK: &str = "gnunet-program-host/runtime-clock";
const SCHEDULER: &str = "gnunet-program-host/runtime";
const RESOLVER: &str = "gnunet-program-host/resolver-broker";
const BROKER: &str = "gnunet-resolver-broker";
const STARTUP: &str = "gnunet-service-startup";
const DETACH: &str = "gnunet-windows-service-supervisor";
const SUPERVISOR: &str = "gnunet-service-startup/supervisor";
const PROCESS: &str = "gnunet-service-runtime/process";
const SIGNALS: &str = "gnunet-service-runtime/signals";
const TRANSPORT: &str = "gnunet-transport-service-host";
const COLOCATED_TRANSPORT: &str = "gnunet-transport-peerstore-runtime";
const TRANSPORT_FOREGROUND_PACKAGES: &[&str] = &["gnunet-native", "gnunet-transport-dv-store-host"];
const INHERITED_ONLY: &[&str] = &[
    SERVICE_DRIVER,
    DETACH,
    SUPERVISOR,
    PROCESS,
    "tokio/process",
    OUTPUT,
];

const fn resolved(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(package, &[RESOLVER, STARTUP, SIGNALS], INHERITED_ONLY)
}

const fn ready(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        package,
        &["gnunet-program-host/service-ready", STARTUP, SIGNALS],
        INHERITED_ONLY,
    )
    .with_features("program")
}

const fn clocked(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        package,
        &[CLOCK, STARTUP, SIGNALS],
        &[
            SERVICE_DRIVER,
            DETACH,
            SUPERVISOR,
            PROCESS,
            "tokio/process",
            OUTPUT,
            SCHEDULER,
            BROKER,
        ],
    )
}

// Providers and URI handlers are child processes; they do not launch services.
const fn clocked_helper(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        package,
        &[CLOCK, STARTUP, PROCESS],
        &[
            SERVICE_DRIVER,
            DETACH,
            SUPERVISOR,
            OUTPUT,
            SCHEDULER,
            BROKER,
        ],
    )
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    resolved("gnunet-abd-command"),
    resolved("gnunet-auto-share"),
    resolved("gnunet-daemon-pt"),
    resolved("gnunet-daemon-topology"),
    resolved("gnunet-hello-cli"),
    resolved("gnunet-nat-auto-cli"),
    resolved("gnunet-nat-cli"),
    resolved("gnunet-peer-tools-host"),
    resolved("gnunet-pils-cli"),
    resolved("gnunet-pt-host").with_features("program"),
    resolved("gnunet-rps-command"),
    resolved("gnunet-scalarproduct-command"),
    resolved(TRANSPORT).with_features("program"),
    ProductionBoundary::direct_packages(TRANSPORT, &[], TRANSPORT_FOREGROUND_PACKAGES)
        .on(TargetScope::Combined),
    ProductionBoundary::direct_packages(TRANSPORT, TRANSPORT_FOREGROUND_PACKAGES, &[])
        .with_features("program")
        .on(TargetScope::All),
    ready("gnunet-dht-service-host"),
    ready("gnunet-nat-host"),
    ready("gnunet-zonemaster-host"),
    clocked("gnunet-directory-command"),
    clocked("gnunet-ecc-command"),
    clocked("gnunet-scrypt-command"),
    clocked_helper("gnunet-bcd-command"),
    clocked_helper("gnunet-qr-command"),
    clocked_helper("gnunet-uri"),
    ProductionBoundary::new(
        COLOCATED_TRANSPORT,
        &[
            "gnunet-transport-dv-bridge-host",
            "gnunet-transport-ipc-host",
        ],
        &[TRANSPORT, "gnunet-statistics-host", "gnunet-program-host"],
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-uri-host",
        &["gnunet-program-host", PROCESS, STARTUP],
        &[
            SERVICE_DRIVER,
            DETACH,
            SUPERVISOR,
            CLOCK,
            OUTPUT,
            SCHEDULER,
            BROKER,
        ],
    ),
    // ARM launches services and drives Resolver directly.
    ProductionBoundary::new(
        "gnunet-arm-cli",
        &[
            "gnunet-arm-client-host",
            PROCESS,
            SIGNALS,
            CLOCK,
            SCHEDULER,
            BROKER,
        ],
        &[SERVICE_DRIVER, RESOLVER, OUTPUT],
    ),
    ProductionBoundary::new("gnunet-arm-cli", &[SUPERVISOR], &[]).on(WINDOWS),
    ProductionBoundary::new("gnunet-arm-cli", &[], &[STARTUP]).on(UNIX_DESKTOP),
    // The Windows executable relaunches itself without using the PROGRAM service driver.
    ProductionBoundary::new(
        "gnunet-service-transport",
        &["gnunet-transport-service-host/program"],
        &[SERVICE_DRIVER],
    ),
    resolved("gnunet-service-transport").on(UNIX_DESKTOP),
    ProductionBoundary::new(
        "gnunet-service-transport",
        &[DETACH, SUPERVISOR, PROCESS],
        &[OUTPUT],
    )
    .on(WINDOWS),
];
