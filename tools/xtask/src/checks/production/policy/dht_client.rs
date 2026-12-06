//! DHT application operations: ordinary IPC, signed HELLO submission, and route verification.

use super::{ProductionBoundary, TargetScope, UNIX_DESKTOP};
use crate::checks::production::Consumers;

const CORE: &str = "gnunet-dht-client";
const HOST: &str = "gnunet-dht-client-host";
const HELLO: &str = "gnunet-hello";
const ROUTING: &str = "gnunet-dht";
const FOREGROUND: &str = "gnunet-dht-command-host";
const PLAIN_COMMANDS: &str = "gnunet-dht-command";
const GET: &str = "gnunet-dht-get";
const HELLO_COMMAND: &str = "gnunet-dht-hello";
const IDENTITY_FILE: &str = "gnunet-pils-host";
const OFFER: &[&str] = &["hello-offer"];
const WITHOUT_SERVER: &[&str] = &["gnunet-block", "gnunet-crypto", "gnunet-dht-service-host"];
const ORDINARY: &[&str] = &[
    HELLO,
    "gnunet-eddsa",
    ROUTING,
    "gnunet-block",
    "gnunet-crypto",
    "gnunet-dht-service-host",
];

const fn client(root: &'static str) -> ProductionBoundary {
    ProductionBoundary::features_of(root, HOST, &[])
}

// Capture inherited process state in main, then pass the owned startup to the foreground.
const fn executable(root: &'static str) -> ProductionBoundary {
    ProductionBoundary::direct_packages(root, &["gnunet-service-startup", FOREGROUND], &[])
}

const fn plain_command(root: &'static str) -> ProductionBoundary {
    ProductionBoundary::new(
        root,
        &[
            "gnunet-program-host/binary-io",
            "gnunet-resolver-broker",
            "gnunet-hash",
        ],
        &[
            HELLO,
            ROUTING,
            IDENTITY_FILE,
            "gnunet-block",
            "gnunet-crypto",
            "gnunet-dht-service-host",
        ],
    )
    .expect_features(HOST, &[])
}

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new(
        CORE,
        &["gnunet-types"],
        &["gnunet-hash", "sha2", HELLO, "gnunet-block", ROUTING],
    )
    .on(TargetScope::All),
    ProductionBoundary::new(CORE, &["gnunet-hash"], ORDINARY)
        .with_features("alloc")
        .on(TargetScope::All),
    ProductionBoundary::new(CORE, &[HELLO, "gnunet-eddsa"], WITHOUT_SERVER)
        .with_features("hello-offer")
        .on(TargetScope::All),
    ProductionBoundary::new(HOST, &[], ORDINARY)
        .expect_features(CORE, &["alloc"])
        .on(TargetScope::All),
    ProductionBoundary::new(HOST, &["gnunet-hello/alloc"], WITHOUT_SERVER)
        .expect_features(CORE, &["alloc", "hello-offer"])
        .with_features("hello-offer")
        .on(TargetScope::All),
    client("gnunet").with_features("official-dht-client"),
    ProductionBoundary::features_of("gnunet", HOST, OFFER)
        .with_features("official-dht-hello-offer"),
    executable(PLAIN_COMMANDS),
    executable(GET),
    executable(HELLO_COMMAND),
    plain_command(FOREGROUND),
    plain_command(FOREGROUND).with_features("query"),
    ProductionBoundary::new(FOREGROUND, &[], &["unicode-normalization"]),
    ProductionBoundary::new(FOREGROUND, &["unicode-normalization"], &[]).with_features("query"),
    plain_command(PLAIN_COMMANDS),
    ProductionBoundary::features_of(PLAIN_COMMANDS, FOREGROUND, &["query"])
        .on(TargetScope::Desktop),
    // Windows verifies the parent startup handshake independently of any DHT command.
    ProductionBoundary::new(FOREGROUND, &[], &["gnunet-eddsa"]).on(UNIX_DESKTOP),
    ProductionBoundary::new(FOREGROUND, &[], &["gnunet-eddsa"])
        .with_features("query")
        .on(UNIX_DESKTOP),
    ProductionBoundary::new(PLAIN_COMMANDS, &[], &["gnunet-eddsa"]).on(UNIX_DESKTOP),
    ProductionBoundary::new(
        GET,
        &[FOREGROUND, IDENTITY_FILE, "gnunet-eddsa"],
        &[
            HELLO,
            "gnunet-pils",
            "gnunet-block",
            "gnunet-crypto",
            "gnunet-dht-service-host",
        ],
    )
    .expect_features(HOST, &[]),
    ProductionBoundary::features_of(GET, ROUTING, &[]).on(TargetScope::Desktop),
    // GET loads an existing identity file; the PILS client and derivation engine are other roles.
    ProductionBoundary::new(GET, &[], &[]).feature_contract(
        IDENTITY_FILE,
        &["identity-read"],
        Consumers::Selected,
    ),
    ProductionBoundary::features_of(GET, FOREGROUND, &["query"]).on(TargetScope::Desktop),
    ProductionBoundary::new(
        HELLO_COMMAND,
        &[FOREGROUND, "gnunet-hello/alloc"],
        &[
            ROUTING,
            IDENTITY_FILE,
            "unicode-normalization",
            "gnunet-block",
            "gnunet-crypto",
            "gnunet-dht-service-host",
        ],
    )
    .expect_features(HOST, OFFER),
    ProductionBoundary::features_of(HELLO_COMMAND, FOREGROUND, &[]).on(TargetScope::Desktop),
    ProductionBoundary::features_of(
        "gnunet-dht-service-host",
        ROUTING,
        &["alloc", "builtin-blocks", "shared-frame"],
    ),
    client("gnunet-cadet-host").with_features("startup"),
    client("gnunet-cadet-host")
        .with_features("program")
        .on(TargetScope::Desktop),
    client("gnunet-fs-host").with_features("server"),
    client("gnunet-service-fs").on(TargetScope::Desktop),
    client("gnunet-regex-server-host"),
    client("gnunet-regex-program-host"),
    client("gnunet-gns-service-host"),
    client("gnunet-pt-host"),
    client("gnunet-pt-host")
        .with_features("program")
        .on(TargetScope::Desktop),
    client("gnunet-zonemaster-host"),
    client("gnunet-zonemaster-host")
        .with_features("program")
        .on(TargetScope::Desktop),
    client("gnunet-daemon-exit").on(TargetScope::Desktop),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cargo_selection::{Features, PackageSelection},
        checks::{
            CheckResult,
            production::{Closure, NormalEdges, Role, cargo_tree},
        },
    };

    #[test]
    fn dht_commands_reject_neighboring_operations_on_existing_edges() -> CheckResult<()> {
        for (root, provider, unintended) in [
            (GET, IDENTITY_FILE, "gnunet-pils-host/derivation"),
            (GET, ROUTING, "gnunet-dht/alloc"),
            (HELLO_COMMAND, FOREGROUND, "gnunet-dht-command-host/query"),
        ] {
            let rule = BOUNDARIES
                .iter()
                .find(|r| {
                    r.selection.package == root
                        && matches!(r.role, Role::Features { package, .. } if package == provider)
                })
                .ok_or_else(|| format!("{root} has no contract for {provider}"))?;
            let tree = cargo_tree(
                PackageSelection::new(root, Features::Only(unintended)),
                "x86_64-unknown-linux-gnu",
                NormalEdges::Runtime,
            )?;
            let error = Closure::parse(&tree, root)?
                .validate(rule, root)
                .err()
                .ok_or_else(|| format!("{root} accepted {unintended}"))?;
            if !error.to_string().contains(&format!(
                "{unintended} (package path: {root} -> {provider})"
            )) {
                return Err(error);
            }
        }
        Ok(())
    }

    #[test]
    fn regex_queries_cannot_enable_signed_hello_offers() -> CheckResult<()> {
        let root = "gnunet-regex-server-host";
        let policy = BOUNDARIES
            .iter()
            .find(|rule| rule.selection.package == root)
            .ok_or("missing REGEX DHT client contract")?;
        let selection =
            PackageSelection::new(root, Features::Only("gnunet-dht-client-host/hello-offer"));
        let tree = cargo_tree(selection, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, root)?
            .validate(policy, root)
            .err()
            .ok_or("REGEX queries enabled HELLO submission")?;
        if !error.to_string().contains("gnunet-dht-client-host/hello-offer (package path: gnunet-regex-server-host -> gnunet-dht-client-host)") {
            return Err(error);
        }
        Ok(())
    }
}
