//! Runtime boundaries that apply across all declared normal Cargo edges.

use super::{CheckResult, Graph, POLICIES};

const GENERIC_RUNTIME: &str = "gnunet-service-runtime";
const GENERIC_RUNTIME_LIBRARIES: &[&str] = &[
    "gnunet-config",
    "gnunet-hash",
    "gnunet-native",
    "gnunet-types",
    "gnunet-wire",
    // Fixed record/key codecs depend only on types, without a service owner.
    "gnunet-gnsrecord",
    "gnunet-resources",
];

const COMMUNICATORS: &[&[&str]] = &[
    &[
        "gnunet-tcp-communicator-host",
        "gnunet-tcp-communicator-runtime",
    ],
    &[
        "gnunet-udp-communicator-host",
        "gnunet-udp-communicator-runtime",
    ],
    &["gnunet-quic-communicator-host"],
    &["gnunet-unix-communicator-host"],
];

const TRANSPORT_COMPOSITION: &[&str] = &[
    "gnunet-transport-ipc-host",
    "gnunet-transport-service-host",
    "gnunet-transport-peerstore-runtime",
    "gnunet-service-transport",
    "gnunet-node-host",
    "gnunet-node",
];

const SHARED_IO_ROOTS: &[&str] = &[
    "gnunet-reclaim-host",
    "gnunet-secretsharing-host",
    "gnunet-secretsharing-keygen-host",
    "gnunet-conversation-host",
    "gnunet-conversation-client-host",
    "gnunet-secretsharing-decrypt-host",
    "gnunet-secretsharing-client-host",
    "gnunet-abd-host",
    "gnunet-consensus-host",
    "gnunet-abd-client-host",
    "gnunet-consensus-client-host",
    "gnunet-scalarproduct-host",
    "gnunet-set-host",
    "gnunet-scalarproduct-client-host",
    "gnunet-set-client-host",
    "gnunet-rps-host",
    "gnunet-rps-client-host",
    "gnunet-regex-server-host",
    "gnunet-transport-dv-bridge-host",
    "gnunet-transport-dv-runtime-host",
    "gnunet-transport-dv-store-host",
    "gnunet-transport-dv-pils-host",
    "gnunet-transport-peerstore-runtime",
    "gnunet-nse-host",
    "gnunet-core-client-host",
    "gnunet-dht-client-host",
    "gnunet-gns-client-host",
    "gnunet-core-host",
    "gnunet-transport-ipc-host",
    "gnunet-resolver-broker",
    "gnunet-resolver-host",
    "gnunet-arm-client-host",
    "gnunet-arm-service-host",
    "gnunet-client-host",
];

impl Graph<'_> {
    pub(in crate::checks) fn validate_service_composition(&self) -> CheckResult<()> {
        for service in POLICIES.iter().filter(|owner| owner.is_service_process()) {
            self.reject_normal_path(
                service.name,
                "service production closure reaches the public facade",
                |target| target == "gnunet",
            )?;
        }
        Ok(())
    }

    pub(in crate::checks) fn validate_generic_runtime_boundary(&self) -> CheckResult<()> {
        self.reject_normal_path(
            GENERIC_RUNTIME,
            "generic runtime reaches domain package",
            |target| !GENERIC_RUNTIME_LIBRARIES.contains(&target),
        )
    }

    pub(in crate::checks) fn validate_shared_io_boundaries(&self) -> CheckResult<()> {
        for &root in SHARED_IO_ROOTS {
            self.reject_normal_path(root, "shared I/O production boundary violated", |target| {
                rejects_shared_io(root, target)
            })?;
        }
        for &family in COMMUNICATORS {
            for &root in family {
                self.reject_normal_path(
                    root,
                    "communicator production boundary violated",
                    |target| {
                        rejects_shared_io(root, target)
                            || TRANSPORT_COMPOSITION.contains(&target)
                            || (!family.contains(&target)
                                && COMMUNICATORS.iter().any(|other| other.contains(&target)))
                    },
                )?;
            }
        }
        Ok(())
    }
}

/// Protocol hosts must not depend on the STATISTICS client or server. The shared
/// CLIENT adapter also inverts Resolver effects instead of importing it.
fn rejects_shared_io(root: &str, target: &str) -> bool {
    if matches!(target, "gnunet-statistics-host" | "gnunet-statistics") {
        return true;
    }
    match root {
        "gnunet-tcp-communicator-runtime" => matches!(
            target,
            "gnunet-core-host"
                | "gnunet-core-client-host"
                | "gnunet-nse-host"
                | "gnunet-dht-client-host"
                | "gnunet-gns-client-host"
        ),
        "gnunet-transport-peerstore-runtime" => matches!(
            target,
            "gnunet-core-host"
                | "gnunet-core-client-host"
                | "gnunet-nse-host"
                | "gnunet-dht-client-host"
                | "gnunet-tcp-communicator-host"
                | "gnunet-udp-communicator-host"
                | "gnunet-transport-service-host"
        ),
        "gnunet-nse-host" => matches!(
            target,
            "gnunet-core-host" | "gnunet-transport-ipc-host" | "gnunet-tcp-communicator-host"
        ),
        "gnunet-gns-client-host" => {
            !matches!(
                target,
                "gnunet-client" | "gnunet-client-host" | "gnunet-crypto"
            ) && !generic_runtime_package(target)
        }
        "gnunet-client-host" => !generic_runtime_package(target),
        _ => false,
    }
}

fn generic_runtime_package(name: &str) -> bool {
    name == GENERIC_RUNTIME || GENERIC_RUNTIME_LIBRARIES.contains(&name)
}
