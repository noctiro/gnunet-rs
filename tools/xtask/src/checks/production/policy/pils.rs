//! PILS has four distinct authorities: remote IPC, initial key files, active keys and service.

use super::{ProductionBoundary, TargetScope};
use crate::{checks::production::Consumers, profiles};

const CORE: &str = "gnunet-pils";
const HOST: &str = "gnunet-pils-host";
const SESSION: &str = profiles::SESSION_CRYPTO;
const PEER_TOOLS: &str = "gnunet-peer-tools-host";
const PEERSTORE: &str = "gnunet-peerstore-client-host";
const TRANSPORT: &str = "gnunet-transport-peerstore-runtime";
const DV_BRIDGE: &str = "gnunet-transport-dv-bridge-host";
const IPC: &[&str] = &["alloc", "shared-frame"];
const DERIVATION: &[&str] = &["derivation"];
const LOCAL: &[&str] = &[
    "active-identity",
    "derivation",
    "alloc",
    "shared-frame",
    "local-key",
];
const SERVER: &[&str] = &[
    "active-identity",
    "derivation",
    "alloc",
    "shared-frame",
    "service",
];
const READ: &[&str] = &["identity-read"];
const STORE: &[&str] = &["identity-read", "identity-store"];
const READ_DERIVE: &[&str] = &["identity-read", "derivation"];
const CLIENT: &[&str] = &["client"];
const MATCHED: &[&str] = &["client", "identity-read", "derivation", "local-key"];
const DAEMON: &[&str] = &["identity-read", "identity-store", "derivation", "service"];
const NODE_HOST: &[&str] = &[
    "client",
    "identity-read",
    "identity-store",
    "derivation",
    "local-key",
    "service",
];
const NODE_CORE: &[&str] = &[
    "alloc",
    "shared-frame",
    "active-identity",
    "derivation",
    "local-key",
    "service",
];

const fn component(
    root: &'static str,
    required: &'static [&'static str],
    excluded: &'static [&'static str],
) -> ProductionBoundary {
    ProductionBoundary::new(root, required, excluded).on(TargetScope::All)
}

const fn roles(
    root: &'static str,
    provider: &'static str,
    exact: &'static [&'static str],
) -> ProductionBoundary {
    component(root, &[], &[]).feature_contract(provider, exact, Consumers::Selected)
}

const RULES: &[ProductionBoundary] = &[
    component(
        CORE,
        &["gnunet-eddsa", "gnunet-hello", "gnunet-hash"],
        &[
            SESSION,
            "gnunet-hello/alloc",
            "gnunet-wire/alloc",
            "zeroize/alloc",
        ],
    ),
    component(
        CORE,
        &["gnunet-hello/alloc", "zeroize/alloc"],
        &[SESSION, "gnunet-wire/alloc"],
    )
    .with_features("alloc"),
    component(
        CORE,
        &["gnunet-hello/alloc", "gnunet-wire/shared-frame"],
        &[SESSION],
    )
    .with_features("shared-frame"),
    ProductionBoundary::inactive(HOST, TargetScope::Combined),
    ProductionBoundary::only_direct(HOST, &["gnunet-eddsa", "gnunet-native", "zeroize"])
        .with_features("identity-read"),
    ProductionBoundary::only_direct(HOST, &["gnunet-eddsa", "gnunet-native", "zeroize"])
        .with_features("initial-signer"),
    ProductionBoundary::only_direct(
        HOST,
        &["gnunet-eddsa", "gnunet-native", "zeroize", "getrandom"],
    )
    .with_features("identity-store"),
    component(HOST, &[], &[CORE, SESSION, "tokio"]).with_features("identity-store"),
    roles(HOST, CORE, DERIVATION).with_features("derivation"),
    component(HOST, &["gnunet-client-host"], &[SESSION])
        .feature_contract(CORE, IPC, Consumers::Ordinary)
        .with_features("client"),
    roles(HOST, CORE, LOCAL).with_features("local-key"),
    roles(HOST, CORE, SERVER).with_features("service"),
    component(PEER_TOOLS, &[], &[PEERSTORE, SESSION]).feature_contract(
        HOST,
        CLIENT,
        Consumers::Ordinary,
    ),
    component(PEER_TOOLS, &[PEERSTORE], &[SESSION]).with_features("hello"),
    roles("gnunet-messenger-service-host", HOST, CLIENT),
    ProductionBoundary::new("gnunet-pils-cli", &[], &[PEERSTORE, SESSION]).feature_contract(
        PEER_TOOLS,
        &[],
        Consumers::Selected,
    ),
    component("gnunet-hello-cli", &[PEERSTORE], &[SESSION])
        .feature_contract(PEER_TOOLS, &["hello"], Consumers::Selected)
        .on(TargetScope::Desktop),
    roles("gnunet-core-host", HOST, READ_DERIVE),
    roles("gnunet-core-host", CORE, DERIVATION),
    roles(DV_BRIDGE, HOST, CLIENT),
    roles(DV_BRIDGE, CORE, IPC),
    roles(TRANSPORT, HOST, CLIENT),
    roles(TRANSPORT, CORE, IPC),
    roles("gnunet-transport-node", TRANSPORT, &["local-key"]).on(TargetScope::Desktop),
    roles("gnunet-node-host", TRANSPORT, &[]),
    roles("gnunet-service-pils", HOST, DAEMON).on(TargetScope::Desktop),
    roles(
        "gnunet-service-secretsharing",
        HOST,
        &["identity-read", "identity-store", "initial-signer"],
    )
    .on(TargetScope::Desktop),
    roles("gnunet-node-host", HOST, NODE_HOST),
    roles("gnunet-node-host", CORE, NODE_CORE),
    roles("gnunet", CORE, &[]).with_features("pils"),
    roles(
        "gnunet",
        CORE,
        &["derivation", "active-identity", "service"],
    )
    .with_features("pils-service"),
    roles("gnunet", HOST, READ).with_features("official-pils-identity-read"),
    roles("gnunet", HOST, STORE).with_features("official-pils-identity-store"),
    component("gnunet", &[], &[SESSION])
        .feature_contract(HOST, CLIENT, Consumers::Selected)
        .with_features("official-pils-client"),
    roles("gnunet", HOST, MATCHED).with_features("official-pils-local-key"),
    roles("gnunet", CORE, LOCAL).with_features("official-pils-local-key"),
    roles("gnunet", HOST, DAEMON).with_features("official-pils-server"),
];

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    const LOCAL_CONSUMERS: &[(&str, &str)] = &[
        ("gnunet-tcp-communicator-runtime", ""),
        ("gnunet-udp-communicator-runtime", ""),
        ("gnunet-udp-communicator-host", "pils-identity"),
        (TRANSPORT, "local-key"),
    ];
    RULES
        .iter()
        .copied()
        .chain(
            ["gnunet-service-consensus", "gnunet-scrypt-command"]
                .map(|root| roles(root, HOST, STORE).on(TargetScope::Desktop)),
        )
        .chain(LOCAL_CONSUMERS.iter().flat_map(|&(root, feature)| {
            [roles(root, HOST, MATCHED), roles(root, CORE, LOCAL)]
                .map(|rule| rule.with_features(feature))
        }))
        .chain(
            std::iter::once("")
                .chain(
                    profiles::library_features(CORE)
                        .into_iter()
                        .flatten()
                        .copied(),
                )
                .map(|f| {
                    ProductionBoundary::new(
                        CORE,
                        &[],
                        &[
                            "gnunet-native",
                            "tokio",
                            "gnunet-wire/std",
                            "gnunet-crypto",
                            "aes",
                            "chacha20",
                            "crypto-bigint",
                            "ctr",
                            "ghash",
                            "poly1305",
                            "salsa20",
                        ],
                    )
                    .on(TargetScope::Combined)
                    .with_features(f)
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo_selection::{Features, PackageSelection};
    use crate::checks::{
        CheckResult,
        production::{Closure, NormalEdges, cargo_tree},
    };

    #[test]
    fn ordinary_pils_operations_reject_neighboring_authorities() -> CheckResult<()> {
        for (root, selection, expanded, denied) in [
            (
                HOST,
                Features::Only("client"),
                "client,gnunet-pils/local-key",
                SESSION,
            ),
            (PEER_TOOLS, Features::Default, "hello", PEERSTORE),
        ] {
            let rule = boundaries()
                .find(|rule| {
                    rule.selection == PackageSelection::new(root, selection)
                        && rule.excludes.contains(&denied)
                })
                .ok_or_else(|| format!("missing {root} boundary for {denied}"))?;
            let tree = cargo_tree(
                PackageSelection::new(root, Features::Only(expanded)),
                "x86_64-unknown-linux-gnu",
                NormalEdges::Runtime,
            )?;
            let error = Closure::parse(&tree, root)?
                .validate(&rule, root)
                .err()
                .ok_or_else(|| format!("{root} accepted {denied}"))?;
            if !error
                .to_string()
                .contains(&format!("{denied} (package path: {root} ->"))
            {
                return Err(error);
            }
        }
        Ok(())
    }
}
