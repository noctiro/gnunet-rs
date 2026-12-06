//! PEERSTORE bootstrap and IPC do not select standalone database storage.

use super::{ProductionBoundary, TargetScope, sqlite};

const HOST: &str = "gnunet-peerstore-host";
const BOOTSTRAP: &str = "gnunet-peerstore-host/bootstrap";
const SERVICE: &str = "gnunet-peerstore-host/service";
const SQLITE: &str = "gnunet-peerstore-host/sqlite";
const DAEMON: &str = "gnunet-service-peerstore";
const FILE_OR_IPC: ProductionBoundary = ProductionBoundary::new(HOST, &[], sqlite::WITHOUT_SQLITE);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new("gnunet-peerstore", &[], sqlite::WITHOUT_SQLITE).on(TargetScope::All),
    FILE_OR_IPC,
    FILE_OR_IPC.with_features("bootstrap"),
    FILE_OR_IPC.with_features("service"),
    ProductionBoundary::new(HOST, sqlite::DURABLE, &[BOOTSTRAP]).with_features("sqlite"),
    ProductionBoundary::new(DAEMON, sqlite::DURABLE, &["gnunet-peerstore-client-host"]),
    ProductionBoundary::new(DAEMON, &[BOOTSTRAP, SERVICE, SQLITE], &[]),
    ProductionBoundary::new("gnunet-peerstore-client-host", &[], sqlite::WITHOUT_SQLITE),
    ProductionBoundary::new(
        "gnunet-transport-ipc-host",
        &[],
        &[
            "gnunet-peerstore",
            HOST,
            "gnunet-transport-peerstore-runtime",
        ],
    )
    .on(TargetScope::All),
    ProductionBoundary::new(
        "gnunet-transport-peerstore-runtime",
        &[BOOTSTRAP],
        sqlite::WITHOUT_SQLITE,
    ),
    ProductionBoundary::new(
        "gnunet",
        &["gnunet-peerstore-client-host"],
        sqlite::WITHOUT_SQLITE,
    )
    .with_features("official-peerstore-client"),
    ProductionBoundary::new("gnunet", &[BOOTSTRAP], sqlite::WITHOUT_SQLITE)
        .with_features("official-peerstore-bootstrap"),
    ProductionBoundary::new("gnunet", &[SERVICE], sqlite::WITHOUT_SQLITE)
        .with_features("official-peerstore-server"),
];
