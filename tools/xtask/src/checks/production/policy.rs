//! Capability contracts for independently resolved production entry points.

mod blocks;
mod cadet;
mod cli;
mod crypto;
mod datastore;
mod dht_cache;
mod dht_client;
mod dns;
mod foreground;
mod identity;
mod image;
mod namecache;
mod namestore;
mod nat;
mod peerstore;
mod pils;
mod postgres;
mod resolver;
mod runtime;
mod secretsharing;
mod session;
mod sqlite;
mod tls;

use super::{
    Consumers, ProductionBoundary,
    targets::{Platform, TargetScope},
};

const WINDOWS: TargetScope = TargetScope::Platforms(&[Platform::Windows]);
const UNIX_DESKTOP: TargetScope = TargetScope::DesktopExcept(Platform::Windows);

const FS_SERVER_REQUIRES: &[&str] = &[
    "gnunet-fs-host/server",
    "gnunet-datastore-host/backend",
    "gnunet-datastore-host/client",
];
const DAEMON_DEPENDENCIES: &[&str] = &[
    "gnunet-program-host",
    "gnunet-resolver-broker",
    "gnunet-service-startup",
];
const PROCESS_FEATURES: &[&str] = &[
    "gnunet-service-runtime/process",
    "gnunet-service-runtime/signals",
    "tokio/process",
    "tokio/signal",
];
const NODE_SERVICES: &[&str] = &[
    "gnunet-dht-service-host/startup",
    "gnunet-cadet-host/startup",
    "gnunet-setu-host",
    "gnunet-gns-service-host",
    "gnunet-namecache-host",
    "gnunet-revocation-host",
];
const STANDALONE_CAPABILITIES: &[&str] = &[
    "gnunet-core-host/program",
    "gnunet-dht-service-host/program",
    "gnunet-cadet-host/program",
    postgres::CONNECTION,
    postgres::DRIVER,
    sqlite::HOST,
    sqlite::DRIVER,
    sqlite::SYS,
    "gnunet-service-startup",
    "gnunet-tun-host/helper-process",
];
const TUN_HELPER: &[&str] = &["gnunet-tun-host/helper-process"];
const TUN_PROCESS_FEATURES: &[&str] = &["tokio/process", "tokio/io-util", "nix/signal"];
const SERVICE_SHELL: &[&str] = &["gnunet-program-host", "gnunet-service-startup"];
const FS_SERVER_EXCLUDES: &[&str] = &[
    "gnunet-fs-host/service",
    "gnunet-fs-host/network",
    "gnunet-fs-host/extraction",
    "gnunet-datastore-host/server",
    postgres::CONNECTION,
    sqlite::HOST,
    "fips203",
    "gnunet-extractor-host",
    "jpxl-decode",
];

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    BOUNDARIES
        .iter()
        .chain(blocks::BOUNDARIES)
        .chain(crypto::BOUNDARIES)
        .chain(datastore::BOUNDARIES)
        .chain(dht_cache::BOUNDARIES)
        .chain(dht_client::BOUNDARIES)
        .chain(dns::BOUNDARIES)
        .chain(foreground::BOUNDARIES)
        .chain(identity::BOUNDARIES)
        .chain(image::BOUNDARIES)
        .chain(namecache::BOUNDARIES)
        .chain(namestore::BOUNDARIES)
        .chain(nat::BOUNDARIES)
        .chain(peerstore::BOUNDARIES)
        .chain(postgres::BOUNDARIES)
        .chain(resolver::BOUNDARIES)
        .chain(runtime::BOUNDARIES)
        .chain(session::BOUNDARIES)
        .chain(sqlite::BOUNDARIES)
        .chain(tls::BOUNDARIES)
        .copied()
        .chain(cadet::boundaries())
        .chain(pils::boundaries())
        .chain(secretsharing::boundaries())
        .chain(cli::boundaries())
}

const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::inactive("gnunet-scalarproduct", TargetScope::Combined).with_features(""),
    ProductionBoundary::inactive("gnunet-compression", TargetScope::Combined).with_features(""),
    ProductionBoundary::new(
        "gnunet-conversation",
        &["gnunet-wire/alloc"],
        &["gnunet-wire/shared-frame", "triomphe"],
    )
    .with_features("alloc")
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-conversation-host",
        &["gnunet-conversation/shared-frame"],
        &[],
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-base32-command",
        &["gnunet-types", "gnunet-program-host/binary-io"],
        &[
            "gnunet-gnsrecord",
            "gnunet-client-host",
            "gnunet-crypto",
            "gnunet-service-startup",
            "gnunet-service-runtime/process",
            "gnunet-resolver-broker",
            "gnunet-program-host/output",
            "gnunet-program-host/service-runtime",
        ],
    ),
    ProductionBoundary::inactive("gnunet-gns-nss-host", WINDOWS),
    ProductionBoundary::new(
        "gnunet-gns-nss-host",
        &["gnunet-gns-client-host", "gnunet-resolver-broker"],
        &[
            "gnunet-program-host",
            "gnunet-service-startup",
            "gnunet-service-runtime/process",
            "gnunet-service-runtime/signals",
        ],
    )
    .on(UNIX_DESKTOP),
    ProductionBoundary::new("gnunet-node-host", NODE_SERVICES, STANDALONE_CAPABILITIES)
        .on(TargetScope::All)
        .expect_features(dht_cache::HOST, &["startup"]),
    ProductionBoundary::new("gnunet-node-sdk", NODE_SERVICES, STANDALONE_CAPABILITIES)
        .on(TargetScope::Sdk),
    ProductionBoundary::new("gnunet-node-sdk", &[], PROCESS_FEATURES).on(TargetScope::Sdk),
    ProductionBoundary::new(
        "gnunet-core-host",
        &["gnunet-service-runtime"],
        SERVICE_SHELL,
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-nse-host",
        &["gnunet-service-runtime"],
        SERVICE_SHELL,
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-pils-host",
        &["gnunet-service-runtime"],
        SERVICE_SHELL,
    )
    .with_features("service")
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-resolver-host",
        &["gnunet-service-runtime"],
        SERVICE_SHELL,
    )
    .on(TargetScope::All),
    ProductionBoundary::new("gnunet-service-core", &["gnunet-core-host/program"], &[])
        .on(TargetScope::DesktopExcept(Platform::Windows)),
    ProductionBoundary::new("gnunet-service-core", &[], &["gnunet-core-host/program"])
        .on(TargetScope::Platforms(&[Platform::Windows])),
    ProductionBoundary::new(
        "gnunet-dht-service-host",
        &["gnunet-pils-host/client", "gnunet-nse-client-host"],
        DAEMON_DEPENDENCIES,
    )
    .with_features("startup")
    .on(TargetScope::All),
    ProductionBoundary::new("gnunet-dht-service-host", &[], PROCESS_FEATURES)
        .with_features("startup")
        .on(TargetScope::All),
    ProductionBoundary::new("gnunet-dht-service-host", DAEMON_DEPENDENCIES, &[])
        .with_features("program"),
    ProductionBoundary::new(
        "gnunet-tun-host",
        &[],
        &[
            "gnunet-tun-host/helper-process",
            "tokio/process",
            "tokio/io-util",
            "nix/signal",
        ],
    )
    .on(TargetScope::All),
    ProductionBoundary::new("gnunet-tun-host", TUN_PROCESS_FEATURES, &[])
        .with_features("helper-process")
        .on(TargetScope::Platforms(&[
            Platform::Linux,
            Platform::OpenHarmony,
        ])),
    ProductionBoundary::new("gnunet-tun-host", &[], TUN_PROCESS_FEATURES)
        .with_features("helper-process")
        .on(TargetScope::Platforms(&[
            Platform::Macos,
            Platform::FreeBsd,
            Platform::Windows,
            Platform::Android,
            Platform::Ios,
            Platform::VisionOs,
            Platform::TvOs,
            Platform::MacCatalyst,
        ])),
    ProductionBoundary::new("gnunet-vpn-host", &["gnunet-tun-host"], TUN_HELPER)
        .on(TargetScope::All),
    ProductionBoundary::new("gnunet-exit-host", &["gnunet-tun-host"], TUN_HELPER),
    ProductionBoundary::new("gnunet", &["gnunet-tun-host"], TUN_HELPER)
        .with_features("official-tun"),
    ProductionBoundary::new("gnunet", &["gnunet-vpn-host"], TUN_HELPER)
        .with_features("official-vpn-server"),
    ProductionBoundary::new("gnunet", &["gnunet-exit-host"], TUN_HELPER)
        .with_features("official-exit"),
    ProductionBoundary::new("gnunet-service-vpn", TUN_HELPER, &[])
        .on(TargetScope::Platforms(&[Platform::Linux])),
    ProductionBoundary::new("gnunet-service-vpn", &[], TUN_HELPER)
        .on(TargetScope::DesktopExcept(Platform::Linux)),
    ProductionBoundary::new("gnunet-daemon-exit", TUN_HELPER, &[])
        .on(TargetScope::Platforms(&[Platform::Linux])),
    ProductionBoundary::new("gnunet-daemon-exit", &[], TUN_HELPER)
        .on(TargetScope::DesktopExcept(Platform::Linux)),
    ProductionBoundary::new("gnunet-wire", &["gnunet-types"], &["gnunet-gnsrecord"]),
    ProductionBoundary::new(
        "gnunet-wire",
        &["gnunet-gnsrecord"],
        &["gnunet-wire/messenger-records"],
    )
    .with_features("namestore"),
    ProductionBoundary::new(
        "gnunet-wire",
        &["gnunet-gnsrecord"],
        &["gnunet-wire/namestore"],
    )
    .with_features("messenger-records"),
    ProductionBoundary::new(
        "gnunet-program-host",
        &["gnunet-service-runtime"],
        PROCESS_FEATURES,
    )
    .with_features("runtime-clock")
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-exit-host",
        &["gnunet-vpn", "sha2"],
        &["gnunet-crypto"],
    ),
    ProductionBoundary::new(
        "gnunet-scalarproduct-host",
        &["gnunet-scalarproduct/alloc", "curve25519-dalek", "sha2"],
        &["gnunet-crypto"],
    ),
    ProductionBoundary::new(
        "gnunet-scalarproduct-command",
        &["gnunet-scalarproduct-client-host", "sha2"],
        &[
            "gnunet-scalarproduct",
            "gnunet-scalarproduct-host",
            "gnunet-paillier",
        ],
    ),
    ProductionBoundary::new("gnunet-crypto", &["gnunet-types"], &["gnunet-wire"]),
    ProductionBoundary::new(
        "gnunet-consensus-client-host",
        &["sha2"],
        &["gnunet-crypto", "gnunet-consensus-host"],
    ),
    ProductionBoundary::new(
        "gnunet-client",
        &["gnunet-wire/alloc"],
        &["gnunet-gnsrecord"],
    )
    .with_features("alloc"),
    ProductionBoundary::new("gnunet-client", &["gnunet-gnsrecord"], &[]).with_features("gns"),
    ProductionBoundary::new(
        "gnunet-snapshot-host",
        &["gnunet-native"],
        &[
            "gnunet-snapshot-host/worker",
            "gnunet-service-runtime",
            "gnunet-crypto",
            "tokio",
        ],
    ),
    ProductionBoundary::new(
        "gnunet-snapshot-host",
        &["tokio/sync"],
        &["gnunet-service-runtime", "tokio/net", "tokio/rt"],
    )
    .with_features("worker"),
    ProductionBoundary::new(
        "gnunet-tcp-replay-host",
        &["gnunet-snapshot-host/worker"],
        &["gnunet-service-runtime"],
    ),
    ProductionBoundary::new("gnunet-service-gns", &["gnunet-snapshot-host/worker"], &[]),
    ProductionBoundary::direct_packages(
        "gnunet-service-gns",
        &["gnunet-gns-service-host"],
        &["gnunet-snapshot-host"],
    ),
    ProductionBoundary::new(
        "gnunet-nse-proof-host",
        &["gnunet-native"],
        &["gnunet-service-runtime", "tokio"],
    ),
    ProductionBoundary::new(
        "gnunet-scrypt-command",
        &["gnunet-nse-proof-host"],
        &[
            "gnunet-client-host",
            "gnunet-core-client-host",
            "gnunet-nse-host",
            "gnunet-pils-host/client",
            "gnunet-resolver-broker",
        ],
    ),
    ProductionBoundary::new(
        "gnunet-client-host",
        &["gnunet-service-runtime", "tokio"],
        PROCESS_FEATURES,
    ),
    ProductionBoundary::new(
        "gnunet-statistics-host",
        &["gnunet-client-host"],
        &["gnunet-statistics"],
    ),
    ProductionBoundary::new(
        "gnunet",
        &["gnunet-client-host"],
        &["gnunet-resolver-broker", "gnunet-service-startup"],
    )
    .with_features("official-client"),
    ProductionBoundary::new(
        "gnunet",
        &["gnunet-client-host", "gnunet-resolver-broker"],
        &["gnunet-service-startup"],
    )
    .with_features("official-resolver-broker"),
    ProductionBoundary::new(
        "gnunet",
        &["gnunet-statistics-host"],
        &["gnunet-statistics-host/server", "gnunet-resolver-broker"],
    )
    .with_features("official-statistics"),
    ProductionBoundary::new(
        "gnunet-service-statistics",
        &["gnunet-statistics-host/server", "gnunet-statistics"],
        &[],
    ),
    ProductionBoundary::new(
        "gnunet-service-reclaim",
        &["gnunet-reclaim-host", "gnunet-statistics-host"],
        &["gnunet-statistics-host/server"],
    ),
    ProductionBoundary::new("gnunet-service-fs", FS_SERVER_REQUIRES, FS_SERVER_EXCLUDES),
    ProductionBoundary::new("gnunet", FS_SERVER_REQUIRES, FS_SERVER_EXCLUDES)
        .with_features("official-fs-server"),
    ProductionBoundary::new(
        "gnunet-helper-fs-publish",
        &[],
        &[
            "gnunet-client-host",
            "gnunet-datastore-host",
            "gnunet-service-runtime",
            "tokio",
        ],
    )
    .feature_contract("gnunet-fs-host", &["extraction"], Consumers::Selected),
];
