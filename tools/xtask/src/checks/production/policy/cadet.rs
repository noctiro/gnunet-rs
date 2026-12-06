//! CADET IPC, local service, peer engine, and their production consumers.

use super::{DAEMON_DEPENDENCIES, PROCESS_FEATURES, ProductionBoundary, TargetScope};

const CORE: &str = "gnunet-cadet";
const HOST: &str = "gnunet-cadet-host";
const DHT: &str = "gnunet-dht";

const SERVICE: &[&str] = &["service"];
const OWNED_SERVICE: &[&str] = &["alloc", "service"];
const ENGINE: &[&str] = &["service", "peer-engine"];
const SHARED_ENGINE: &[&str] = &["service", "peer-engine", "alloc", "shared-frame"];
const STARTUP: &[&str] = &["service", "peer-engine", "startup"];
const PROGRAM: &[&str] = &["service", "peer-engine", "startup", "program"];
const PEER_PORTS: &[&str] = &["gnunet-core-client-host", "gnunet-pils-host/client"];
const WITHOUT_PEERS: &[&str] = &[
    "gnunet-core-client-host",
    "gnunet-pils-host",
    "gnunet-session-crypto",
    "gnunet-dht-client-host",
];
const WITHOUT_ROUTING: &[&str] = &[
    "gnunet-dht-service-host",
    "gnunet-block/plugins",
    "gnunet-dht-client-host/hello-offer",
    "gnunet-dht-client/hello-offer",
];

// Constrain the CADET dependency, not unrelated work in the consuming service.
const CLIENT_LIBRARIES: &[&str] = &[
    "gnunet-conversation-host",
    "gnunet-exit-host",
    "gnunet-messenger-service-host",
    "gnunet-pt-host",
    "gnunet-rps-host",
    "gnunet-scalarproduct-host",
    "gnunet-set-host",
    "gnunet-seti-host",
    "gnunet-setu-host",
    "gnunet-vpn-host",
];
const CLIENT_EXECUTABLES: &[&str] = &[
    "gnunet-cadet-command",
    "gnunet-daemon-exit",
    "gnunet-service-fs",
    "gnunet-service-rps",
    "gnunet-service-scalarproduct",
    "gnunet-service-set",
    "gnunet-service-seti",
    "gnunet-service-setu",
    "gnunet-service-vpn",
];

const HOST_ENGINE: ProductionBoundary = ProductionBoundary::new(HOST, PEER_PORTS, &[])
    .on(TargetScope::All)
    .expect_features(CORE, SHARED_ENGINE);
const PATH_VERIFIER: ProductionBoundary =
    ProductionBoundary::new(HOST, &["gnunet-dht-client-host"], WITHOUT_ROUTING)
        .on(TargetScope::All)
        .expect_features(DHT, &[]);

const RULES: &[ProductionBoundary] = &[
    ProductionBoundary::new(
        CORE,
        &["gnunet-hash", "zeroize"],
        &["gnunet-eddsa", "gnunet-session-crypto"],
    )
    .with_features("service")
    .on(TargetScope::All),
    ProductionBoundary::new(HOST, &["gnunet-client-host"], WITHOUT_PEERS)
        .on(TargetScope::All)
        .expect_features(CORE, &[]),
    ProductionBoundary::new(HOST, &["gnunet-resources"], WITHOUT_PEERS)
        .with_features("service")
        .on(TargetScope::All)
        .expect_features(CORE, OWNED_SERVICE),
    HOST_ENGINE.with_features("peer-engine"),
    ProductionBoundary::new(
        HOST,
        &[],
        &[
            "gnunet-dht-client-host",
            "gnunet-transport-application-host",
        ],
    )
    .with_features("peer-engine")
    .on(TargetScope::Combined),
    HOST_ENGINE.with_features("startup"),
    PATH_VERIFIER.with_features("startup"),
    PATH_VERIFIER.with_features("program"),
    ProductionBoundary::new(HOST, &[], DAEMON_DEPENDENCIES)
        .with_features("startup")
        .on(TargetScope::Combined),
    ProductionBoundary::new(HOST, &[], PROCESS_FEATURES)
        .with_features("startup")
        .on(TargetScope::Combined),
    ProductionBoundary::new(HOST, DAEMON_DEPENDENCIES, &[]).with_features("program"),
    ProductionBoundary::new("gnunet-service-cadet", &[], WITHOUT_ROUTING)
        .expect_features(HOST, PROGRAM),
    // The node also owns an actual DHT service: its DHT features legitimately unify.
    ProductionBoundary::features_of("gnunet-node-host", HOST, STARTUP),
    ProductionBoundary::features_of("gnunet-fs-host", HOST, &[]).with_features("server"),
    ProductionBoundary::features_of("gnunet-exit-host", HOST, &[]).with_features("helper-process"),
    ProductionBoundary::features_of("gnunet-vpn-host", HOST, &[]).with_features("helper-process"),
    ProductionBoundary::features_of("gnunet-pt-host", HOST, &[])
        .with_features("program")
        .on(TargetScope::Desktop),
    ProductionBoundary::features_of("gnunet", HOST, &[]).with_features("official-cadet-client"),
    ProductionBoundary::new("gnunet", &[], WITHOUT_PEERS)
        .with_features("official-cadet-server")
        .on(TargetScope::All)
        .expect_features(HOST, SERVICE),
    ProductionBoundary::features_of("gnunet", CORE, OWNED_SERVICE)
        .with_features("official-cadet-server"),
    ProductionBoundary::new("gnunet", PEER_PORTS, &["gnunet-dht-client-host"])
        .with_features("official-cadet-peer-engine")
        .on(TargetScope::All)
        .expect_features(HOST, ENGINE),
    ProductionBoundary::features_of("gnunet", CORE, SHARED_ENGINE)
        .with_features("official-cadet-peer-engine"),
    ProductionBoundary::features_of("gnunet", CORE, &[]).with_features("cadet"),
    ProductionBoundary::features_of("gnunet", CORE, SERVICE).with_features("cadet-service"),
    ProductionBoundary::features_of("gnunet", CORE, ENGINE).with_features("cadet-peer-engine"),
];

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    RULES
        .iter()
        .copied()
        .chain(
            CLIENT_LIBRARIES
                .iter()
                .map(|&root| ProductionBoundary::features_of(root, HOST, &[])),
        )
        .chain(
            CLIENT_EXECUTABLES.iter().map(|&root| {
                ProductionBoundary::features_of(root, HOST, &[]).on(TargetScope::Desktop)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cargo_selection::{Features, PackageSelection},
        checks::{
            CheckResult,
            production::{Closure, NormalEdges, cargo_tree},
        },
    };

    #[test]
    fn command_cannot_activate_cadet_service_on_its_existing_ipc_edge() -> CheckResult<()> {
        let root = "gnunet-cadet-command";
        let rule = boundaries()
            .find(|rule| rule.selection.package == root)
            .ok_or("missing CADET command contract")?;
        let expanded = PackageSelection::new(root, Features::Only("gnunet-cadet-host/service"));
        let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, root)?
            .validate(&rule, root)
            .err()
            .ok_or("CADET command accepted a local service")?;
        if !error.to_string().contains("gnunet-cadet-host/service") {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn local_service_cannot_activate_tunnels_through_its_portable_dependency() -> CheckResult<()> {
        let service = PackageSelection::new(HOST, Features::Only("service"));
        let rule = boundaries()
            .find(|rule| {
                rule.selection == service && rule.excludes.contains(&"gnunet-session-crypto")
            })
            .ok_or("missing local CADET service contract")?;
        let expanded =
            PackageSelection::new(HOST, Features::Only("service,gnunet-cadet/peer-engine"));
        let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, HOST)?
            .validate(&rule, HOST)
            .err()
            .ok_or("local CADET service accepted tunnel cryptography")?;
        if !error.to_string().contains("gnunet-session-crypto") {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn startup_cannot_activate_routing_for_path_verification() -> CheckResult<()> {
        let expanded = PackageSelection::new(HOST, Features::Only("startup,gnunet-dht/alloc"));
        let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, HOST)?
            .validate(&PATH_VERIFIER.with_features("startup"), HOST)
            .err()
            .ok_or("CADET startup accepted DHT routing state")?;
        if !error.to_string().contains("gnunet-dht/alloc") {
            return Err(error);
        }
        Ok(())
    }
}
