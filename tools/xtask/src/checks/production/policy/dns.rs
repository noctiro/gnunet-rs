//! Privileged DNS helper, standalone daemon and Apple extension products.
use super::{PROCESS_FEATURES, Platform, ProductionBoundary, TargetScope, UNIX_DESKTOP, WINDOWS};

const PARENT: &str = "gnunet-dns-service-host/helper-process";
const UNIX_PARENT: &str = "gnunet-dns-service-host/unix-helper-process";
const HOST_PROVIDER: &str = "gnunet-dns-service-host/apple-dns-proxy";
const PROVIDER: &str = "gnunet-apple-dns-provider-host";
const EXTENSION: &str = "gnunet-apple-dns-provider-host/system-extension";
const APPLE_PROXY: &str = "gnunet-apple-dns-proxy";
const APPLE_PROVIDER: &str = "gnunet-apple-dns-proxy/provider";
const APPLE_CONTROL: &str = "gnunet-apple-dns-proxy/control";
const APPLE_POLICY: &str = "gnunet-dns-config/apple-provider";
const MACOS: TargetScope = TargetScope::Platforms(&[Platform::Macos]);
const WITH_PROVIDER: TargetScope =
    TargetScope::Platforms(&[Platform::Macos, Platform::Ios, Platform::VisionOs]);
const WITHOUT_PROVIDER: TargetScope = TargetScope::Platforms(&[
    Platform::Linux,
    Platform::Windows,
    Platform::FreeBsd,
    Platform::Android,
    Platform::OpenHarmony,
    Platform::TvOs,
    Platform::MacCatalyst,
]);
const BACKEND: &str = "gnunet-dns-service-host/helper-backend";
const DEVICE: &str = "gnunet-dns-service-host/tun-device";
const TUN: &str = "gnunet-tun-host";

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::only_direct(APPLE_PROXY, &["libc"]).on(WITH_PROVIDER),
    ProductionBoundary::inactive(APPLE_PROXY, WITHOUT_PROVIDER),
    ProductionBoundary::new(
        APPLE_PROXY,
        &["block2", "objc2", "objc2-foundation", "zeroize"],
        &[APPLE_CONTROL, PROVIDER, PARENT, BACKEND, DEVICE, TUN],
    )
    .with_features("provider")
    .on(WITH_PROVIDER),
    ProductionBoundary::inactive(APPLE_PROXY, WITHOUT_PROVIDER).with_features("provider"),
    ProductionBoundary::new(
        APPLE_PROXY,
        &["block2", "objc2", "objc2-foundation"],
        &[
            APPLE_PROVIDER,
            PROVIDER,
            "gnunet-dns-service-host",
            "gnunet-service-dns",
            "zeroize",
        ],
    )
    .with_features("control")
    .on(MACOS),
    ProductionBoundary::inactive(APPLE_PROXY, WITHOUT_PROVIDER).with_features("control"),
    ProductionBoundary::new("gnunet-dns-config", &[], &[APPLE_PROXY, APPLE_POLICY]),
    ProductionBoundary::new(
        "gnunet-dns-config",
        &["gnunet-dns-config/configuration", APPLE_PROXY],
        &[
            APPLE_PROVIDER,
            APPLE_CONTROL,
            "block2",
            "objc2",
            "objc2-foundation",
        ],
    )
    .with_features("apple-provider")
    .on(WITH_PROVIDER),
    ProductionBoundary::new(
        "gnunet-dns-service-host",
        &["gnunet-wire"],
        &[
            "gnunet-vpn",
            DEVICE,
            TUN,
            PARENT,
            UNIX_PARENT,
            BACKEND,
            "tokio/process",
            "tokio/signal",
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/signals",
            "gnunet-crypto",
            APPLE_PROXY,
            APPLE_POLICY,
            "block2",
            "objc2",
            "objc2-foundation",
        ],
    ),
    ProductionBoundary::new(
        "gnunet-dns-service-host",
        &[
            "gnunet-program-host/runtime-clock",
            APPLE_POLICY,
            APPLE_PROVIDER,
            "block2",
            "objc2",
            "objc2-foundation",
        ],
        &[
            "tokio/process",
            "tokio/signal",
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/signals",
            PARENT,
            UNIX_PARENT,
            BACKEND,
            DEVICE,
            TUN,
            "gnunet-dns-service-host/configured",
            "gnunet-program-host/service-runtime",
            "gnunet-service-startup",
            APPLE_CONTROL,
        ],
    )
    .with_features("apple-dns-proxy")
    .on(WITH_PROVIDER),
    ProductionBoundary::new(
        "gnunet-dns-service-host",
        &[],
        &[
            APPLE_PROXY,
            "block2",
            "objc2",
            "objc2-foundation",
            DEVICE,
            TUN,
        ],
    )
    .with_features("apple-dns-proxy")
    .on(WITHOUT_PROVIDER),
    ProductionBoundary::new(PROVIDER, &[HOST_PROVIDER], PROCESS_FEATURES).on(WITH_PROVIDER),
    ProductionBoundary::new(PROVIDER, &[APPLE_PROVIDER], &[APPLE_CONTROL, DEVICE, TUN])
        .on(WITH_PROVIDER),
    ProductionBoundary::inactive(PROVIDER, WITHOUT_PROVIDER),
    ProductionBoundary::new(
        "gnunet-node-sdk",
        &[APPLE_PROVIDER, HOST_PROVIDER, "block2", "objc2-foundation"],
        &[
            APPLE_CONTROL,
            "gnunet-dns-service-host/configured",
            "gnunet-program-host/service-runtime",
        ],
    )
    .on(TargetScope::Platforms(&[Platform::Ios, Platform::VisionOs])),
    ProductionBoundary::new(
        "gnunet-node-sdk",
        &[],
        &[APPLE_PROXY, HOST_PROVIDER, "block2", "objc2-foundation"],
    )
    .on(TargetScope::Platforms(&[
        Platform::Macos,
        Platform::Android,
        Platform::OpenHarmony,
        Platform::TvOs,
        Platform::MacCatalyst,
    ])),
    ProductionBoundary::new(
        "gnunet",
        &[PROVIDER, HOST_PROVIDER, APPLE_PROVIDER],
        &[
            EXTENSION,
            APPLE_CONTROL,
            PARENT,
            UNIX_PARENT,
            BACKEND,
            DEVICE,
            TUN,
            "gnunet-service-startup",
            "tokio/process",
            "tokio/signal",
        ],
    )
    .with_features("official-apple-dns-provider")
    .on(WITH_PROVIDER),
    ProductionBoundary::new(
        "gnunet",
        &[],
        &[
            PROVIDER,
            "gnunet-dns-service-host",
            APPLE_PROXY,
            "gnunet-native",
        ],
    )
    .with_features("official-apple-dns-provider")
    .on(WITHOUT_PROVIDER),
    ProductionBoundary::new(
        "gnunet-service-dns",
        &[
            "gnunet-service-dns/daemon",
            "gnunet-dns-service-host/configured",
            "gnunet-service-startup",
        ],
        &[
            PARENT,
            BACKEND,
            PROVIDER,
            HOST_PROVIDER,
            APPLE_PROXY,
            APPLE_POLICY,
        ],
    ),
    ProductionBoundary::new(
        "gnunet-service-dns",
        &[APPLE_POLICY, APPLE_CONTROL],
        &[
            "gnunet-service-dns/daemon",
            PROVIDER,
            "gnunet-dns-service-host",
            DEVICE,
            TUN,
            APPLE_PROVIDER,
            "gnunet-service-startup",
            "gnunet-program-host",
            "tokio/process",
            "tokio/signal",
        ],
    )
    .with_features("macos-dns-control")
    .on(MACOS),
    ProductionBoundary::new(
        "gnunet-service-dns",
        &[
            EXTENSION,
            HOST_PROVIDER,
            APPLE_PROVIDER,
            "gnunet-service-runtime/signals",
            "tokio/signal",
        ],
        &[
            PARENT,
            UNIX_PARENT,
            BACKEND,
            DEVICE,
            TUN,
            "tokio/process",
            "gnunet-service-runtime/process",
            "gnunet-service-dns/daemon",
            "gnunet-service-startup",
            "gnunet-program-host/service-runtime",
            APPLE_CONTROL,
        ],
    )
    .with_features("macos-dns-proxy")
    .on(MACOS),
    // The helper provisions kernel interception. Only the daemon owns a helper child.
    ProductionBoundary::new(
        "gnunet-helper-dns",
        &[BACKEND, TUN, "tokio/process", "tokio/signal"],
        &[
            PARENT,
            UNIX_PARENT,
            DEVICE,
            "gnunet-service-startup",
            APPLE_PROXY,
        ],
    )
    .on(UNIX_DESKTOP),
    ProductionBoundary::inactive("gnunet-helper-dns", WINDOWS),
    ProductionBoundary::new(
        "gnunet-service-dns",
        &[UNIX_PARENT, "tokio/process"],
        &[DEVICE, TUN],
    )
    .on(UNIX_DESKTOP),
    // Windows PROGRAM supervises its process. Its DNS backend never executes HELPER_BINARY.
    ProductionBoundary::new(
        "gnunet-service-dns",
        &[
            DEVICE,
            TUN,
            "gnunet-windows-service-supervisor",
            "gnunet-service-runtime/process",
        ],
        &[PARENT],
    )
    .on(WINDOWS),
    ProductionBoundary::new(
        "gnunet",
        &[PARENT, BACKEND, DEVICE, TUN],
        &[
            "gnunet-dns-service-host/configured",
            HOST_PROVIDER,
            APPLE_PROVIDER,
            APPLE_CONTROL,
        ],
    )
    .with_features("official-dns-server"),
];
