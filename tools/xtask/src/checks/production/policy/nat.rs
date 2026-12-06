//! Capability ownership for NAT discovery, challenges, proposals and commands.
use super::{Platform, ProductionBoundary, TargetScope, WINDOWS};

const RAW: &str = "gnunet-native/raw-nat";
const EXECUTE: &str = "gnunet-nat-helper-host/execution";
const SUPERVISE: &str = "gnunet-nat-helper-host/supervisor";
const HELPER_RUNTIME: &str = "gnunet-native/helper-runtime";
const HELPER: &str = "gnunet-nat-helper-host";
const RAW_TARGETS: TargetScope = TargetScope::Platforms(&[
    Platform::Linux,
    Platform::Macos,
    Platform::Windows,
    Platform::FreeBsd,
    Platform::Android,
    Platform::OpenHarmony,
]);
const fn executable(package: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        package,
        &[RAW, HELPER_RUNTIME],
        &["gnunet-service-runtime", "tokio"],
    )
    .expect_features(HELPER, &["execution"])
    .on(RAW_TARGETS)
}

const STUN: &str = "gnunet-nat-host/stun";
const HOST: &str = "gnunet-nat-host";
const TEST_HOST: &str = "gnunet-nat-test-host";
const CLIENT: &str = "gnunet-client-host";
const STATE: &str = "gnunet-nat/alloc";
const REVERSAL: &str = "gnunet-nat-host/reversal";
const NO_HELPERS: &[&str] = &[REVERSAL, HELPER, RAW, HELPER_RUNTIME];
const WITHOUT_PROVIDERS: &[&str] = &[
    CLIENT,
    "gnunet-http-host",
    "gnunet-resolver-broker",
    "quick-xml",
    "rustls",
];

const fn client_boundary(root: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(root, &[], &[STATE, REVERSAL, HELPER, RAW, HELPER_RUNTIME])
        .on(TargetScope::Combined)
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::inactive(HELPER, TargetScope::All),
    executable("gnunet-helper-nat-client"),
    executable("gnunet-helper-nat-server"),
    ProductionBoundary::features_of(HOST, HELPER, &["supervisor"])
        .with_features("reversal")
        .on(RAW_TARGETS),
    ProductionBoundary::features_of(HOST, HELPER, &["supervisor"])
        .with_features("challenge")
        .on(RAW_TARGETS),
    ProductionBoundary::new(
        HELPER,
        &[SUPERVISE, "tokio/process"],
        &[
            EXECUTE,
            RAW,
            HELPER_RUNTIME,
            "gnunet-service-runtime/process",
        ],
    )
    .with_features("supervisor")
    .on(RAW_TARGETS),
    ProductionBoundary::new(
        HELPER,
        &["gnunet-service-runtime/child-stdio"],
        &["gnunet-service-runtime/named-pipe"],
    )
    .with_features("supervisor")
    .on(WINDOWS),
    ProductionBoundary::new("gnunet-tun-helper-host", &[HELPER_RUNTIME], &[EXECUTE, RAW])
        .on(TargetScope::Platforms(&[Platform::Linux])),
    ProductionBoundary::new("gnunet-nat-cli", &[STUN], &[])
        .expect_features(TEST_HOST, &["monitor-command"]),
    ProductionBoundary::features_of("gnunet-nat-auto-cli", TEST_HOST, &["auto-command"])
        .on(TargetScope::Desktop),
    ProductionBoundary::features_of("gnunet", TEST_HOST, &[]).with_features("official-nat-test"),
    ProductionBoundary::features_of(TEST_HOST, HOST, &["stun"]).with_features("monitor-command"),
    client_boundary(TEST_HOST),
    client_boundary(TEST_HOST).with_features("auto-command"),
    client_boundary(TEST_HOST).with_features("monitor-command"),
    client_boundary("gnunet-nat-cli"),
    client_boundary("gnunet-nat-auto-cli"),
    client_boundary("gnunet").with_features("official-nat-test"),
    ProductionBoundary::new("gnunet-nat-auto-cli", &[], &[HOST]).on(TargetScope::Combined),
    ProductionBoundary::new(
        TEST_HOST,
        &[CLIENT, "gnunet-nat-client-host", "gnunet-service-runtime"],
        &[],
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        TEST_HOST,
        &[],
        &[
            HOST,
            "gnunet-program-host",
            "gnunet-service-startup",
            "gnunet-resolver-broker",
        ],
    )
    .on(TargetScope::Combined),
    ProductionBoundary::new(TEST_HOST, &[], &[HOST])
        .with_features("auto-command")
        .on(TargetScope::Combined),
    ProductionBoundary::only_direct(HOST, &["gnunet-service-runtime", "gnunet-types"]),
    ProductionBoundary::direct_packages(
        HOST,
        &["gnunet-config", "gnunet-wire"],
        &["gnunet-native", CLIENT],
    )
    .with_features("ipc")
    .on(TargetScope::All),
    ProductionBoundary::direct_packages(
        HOST,
        &["gnunet-config", "gnunet-native"],
        &["gnunet-wire"],
    )
    .with_features("stun")
    .on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], &[CLIENT, STUN]).on(TargetScope::Combined),
    ProductionBoundary::new(HOST, &[CLIENT], &[])
        .with_features("stun")
        .on(TargetScope::All),
    ProductionBoundary::new(
        HOST,
        &[],
        &[STATE, "gnunet-nat-host/providers", "gnunet-http-host"],
    )
    .with_features("stun")
    .on(TargetScope::Combined),
    ProductionBoundary::new("gnunet-service-nat-auto", &[], WITHOUT_PROVIDERS)
        .expect_features(HOST, &["ipc", "program"]),
    ProductionBoundary::new("gnunet-service-nat-auto", &[], &["gnunet-nat-helper-host"]),
    ProductionBoundary::new("gnunet-nat-server", &[SUPERVISE], WITHOUT_PROVIDERS)
        .expect_features(HOST, &["challenge", "ipc", "program", "reversal"]),
    ProductionBoundary::new("gnunet-nat-server", &[], &[EXECUTE, RAW]),
    ProductionBoundary::features_of("gnunet", HOST, &["ipc", "providers", "stun"])
        .with_features("official-nat"),
    ProductionBoundary::features_of(
        "gnunet-node-host",
        HOST,
        &["ipc", "providers", "service", "stun"],
    ),
    ProductionBoundary::features_of(
        "gnunet-node-host",
        HOST,
        &["ipc", "providers", "reversal", "service", "stun"],
    )
    .with_features("nat-reversal")
    .on(RAW_TARGETS),
    ProductionBoundary::new(
        "gnunet-service-nat",
        &["gnunet-http-host", SUPERVISE, "gnunet-resolver-broker"],
        &[EXECUTE, RAW],
    )
    .expect_features(
        HOST,
        &["ipc", "program", "providers", "reversal", "service", "stun"],
    ),
    ProductionBoundary::new(HOST, &["gnunet-nat-host/providers", STUN], NO_HELPERS)
        .with_features("service"),
    ProductionBoundary::new(
        "gnunet-node",
        &["gnunet-nat-host/reversal", SUPERVISE],
        &[EXECUTE, RAW],
    ),
    ProductionBoundary::new(
        "gnunet-node-sdk",
        &["gnunet-nat-host/providers", STUN],
        NO_HELPERS,
    )
    .on(TargetScope::Sdk),
];
