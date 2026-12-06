//! Independent production feature selections shared by every native CI host.

pub(crate) mod cli;
pub(crate) mod image_check;
pub(crate) mod image_targets;
pub(crate) mod node;

use crate::cargo_selection::{Features, PackageSelection};

pub(crate) const SESSION_CRYPTO: &str = "gnunet-session-crypto";
pub(crate) const SESSION_OPERATIONS: &[&str] = &[
    "aead",
    "cake",
    "elligator",
    "exchange",
    "gcm",
    "hpke",
    "kdf",
    "tcp",
    "transcript",
    "udp",
];

// Features that promise usable standalone libraries, including the empty selection.
// The declaration check rejects unprofiled additions and removed features.
const ISOLATED_LIBRARIES: &[(&str, &[&str])] = &[
    ("gnunet-apple-dns-proxy", &["control", "provider"]),
    ("gnunet-block", &["alloc", "dns", "plugins", "revocation"]),
    (
        "gnunet-cadet",
        &["alloc", "peer-engine", "service", "shared-frame"],
    ),
    (
        "gnunet-cadet-host",
        &["peer-engine", "program", "service", "startup"],
    ),
    ("gnunet-crypto", &["pow", "symmetric", "zone-keys"]),
    (
        "gnunet-datastore-host",
        &["backend", "client", "postgres", "server", "sqlite"],
    ),
    ("gnunet-dht", &["alloc", "builtin-blocks", "shared-frame"]),
    ("gnunet-dht-client", &["alloc", "hello-offer"]),
    ("gnunet-dht-client-host", &["hello-offer"]),
    ("gnunet-dht-command-host", &["query"]),
    (
        "gnunet-dht-service-host",
        &["postgres", "program", "sqlite", "startup"],
    ),
    ("gnunet-namecache-host", &["postgres", "sqlite"]),
    ("gnunet-namestore-host", &["postgres", "sqlite"]),
    ("gnunet-namestore-storage", &["postgres", "sqlite"]),
    ("gnunet-peer-tools-host", &["hello"]),
    ("gnunet-peerstore-host", &["bootstrap", "service", "sqlite"]),
    ("gnunet-sqlite-host", &[]),
    ("gnunet-transport-peerstore-runtime", &["local-key"]),
    (
        "gnunet-pils",
        &[
            "alloc",
            "shared-frame",
            "derivation",
            "active-identity",
            "local-key",
            "service",
        ],
    ),
    (
        "gnunet-pils-host",
        &[
            "identity-read",
            "identity-store",
            "initial-signer",
            "derivation",
            "client",
            "local-key",
            "service",
        ],
    ),
    ("gnunet-pt", &["alloc", "discovery"]),
    (
        "gnunet-nat-host",
        &[
            "challenge",
            "ipc",
            "program",
            "providers",
            "reversal",
            "service",
            "stun",
        ],
    ),
    ("gnunet-nat-test-host", &["auto-command", "monitor-command"]),
    ("gnunet-nat-helper-host", &["execution", "supervisor"]),
    ("gnunet-gnscrypto", &["alloc", "payload", "shared-frame"]),
    (SESSION_CRYPTO, SESSION_OPERATIONS),
];

pub(crate) fn library_features(package: &str) -> Option<&'static [&'static str]> {
    ISOLATED_LIBRARIES
        .iter()
        .find_map(|&(name, features)| (name == package).then_some(features))
}

enum Target {
    Library,
    Binary(&'static str),
    Binaries,
}

struct BuildProfile {
    selection: PackageSelection<'static>,
    target: Target,
}

impl BuildProfile {
    const fn library(package: &'static str, features: &'static str) -> Self {
        Self {
            selection: PackageSelection::new(package, Features::Only(features)),
            target: Target::Library,
        }
    }

    const fn binary(package: &'static str, binary: &'static str, features: &'static str) -> Self {
        Self {
            selection: PackageSelection::new(package, Features::Only(features)),
            target: Target::Binary(binary),
        }
    }

    const fn image_binary(selection: PackageSelection<'static>) -> Self {
        Self {
            selection,
            target: Target::Binary(selection.package),
        }
    }

    const fn cli(features: &'static str) -> Self {
        Self {
            selection: PackageSelection::new(cli::PACKAGE, Features::Only(features)),
            target: Target::Binaries,
        }
    }

    fn check_args(&self) -> impl Iterator<Item = &'static str> {
        let target = match self.target {
            Target::Library => [Some("--lib"), None],
            Target::Binary(binary) => [Some("--bin"), Some(binary)],
            Target::Binaries => [Some("--bins"), None],
        };
        ["check", "--locked"]
            .into_iter()
            .chain(self.selection.args())
            .chain(target.into_iter().flatten())
    }

    fn command(&self) -> Vec<&'static str> {
        std::iter::once("cargo").chain(self.check_args()).collect()
    }
}

// Separate Cargo invocations keep other workspace packages and development
// dependencies from supplying a missing production feature.
const PROFILES: &[BuildProfile] = &[
    BuildProfile::library("gnunet-hash", ""),
    BuildProfile::library("gnunet", "pt-discovery"),
    BuildProfile::library("gnunet-rps", "crypto"),
    BuildProfile::library("gnunet-service-startup", ""),
    BuildProfile::library("gnunet-program-host", "service-runtime"),
    BuildProfile::library("gnunet-program-host", "service-ready"),
    BuildProfile::library("gnunet-program-host", "parent-stop"),
    BuildProfile::library("gnunet-program-host", "runtime-clock"),
    BuildProfile::library("gnunet-program-host", "binary-io"),
    BuildProfile::library("gnunet-fs-host", "extraction"),
    BuildProfile::library("gnunet-fs-host", "service"),
    BuildProfile::library("gnunet-fs-host", "server"),
    BuildProfile::library("gnunet-quic-communicator-host", "program"),
    BuildProfile::library("gnunet-quic-communicator-host", "program,h3-profile"),
    BuildProfile::library("gnunet-gns-proxy-host", ""),
    BuildProfile::binary(
        "gnunet-gns-proxy-setup-ca-command",
        "gnunet-gns-proxy-setup-ca",
        "",
    ),
    BuildProfile::library("gnunet-dns2gns-host", ""),
    BuildProfile::library("gnunet-messenger-service-host", ""),
    BuildProfile::library("gnunet-rest-host", ""),
    BuildProfile::library("gnunet-rest-host", "oidc"),
    BuildProfile::library("gnunet-node-host", ""),
    BuildProfile::library("gnunet-transport-service-host", "program"),
    BuildProfile::library("gnunet-tun-host", ""),
    BuildProfile::binary("gnunet-service-dht", "gnunet-service-dht", ""),
    BuildProfile::binary("gnunet-service-dht", "gnunet-service-dht", "postgres"),
    BuildProfile::binary("gnunet-service-dht", "gnunet-service-dht", "sqlite"),
    BuildProfile::binary("gnunet-service-datastore", "gnunet-service-datastore", ""),
    BuildProfile::binary(
        "gnunet-service-datastore",
        "gnunet-service-datastore",
        "postgres",
    ),
    BuildProfile::binary(
        "gnunet-service-datastore",
        "gnunet-service-datastore",
        "sqlite",
    ),
    BuildProfile::binary("gnunet-dht-command", "gnunet-dht-put", ""),
    BuildProfile::binary("gnunet-dht-command", "gnunet-dht-monitor", ""),
    BuildProfile::binary("gnunet-dht-get", "gnunet-dht-get", ""),
    BuildProfile::binary("gnunet-dht-hello", "gnunet-dht-hello", ""),
    BuildProfile::binary("gnunet-service-namecache", "gnunet-service-namecache", ""),
    BuildProfile::binary(
        "gnunet-service-namecache",
        "gnunet-service-namecache",
        "postgres",
    ),
    BuildProfile::binary(
        "gnunet-service-namecache",
        "gnunet-service-namecache",
        "sqlite",
    ),
    BuildProfile::binary("gnunet-service-namestore", "gnunet-service-namestore", ""),
    BuildProfile::binary(
        "gnunet-service-namestore",
        "gnunet-service-namestore",
        "postgres",
    ),
    BuildProfile::binary(
        "gnunet-service-namestore",
        "gnunet-service-namestore",
        "sqlite",
    ),
    BuildProfile::binary("gnunet-namestore-dbtool", "gnunet-namestore-dbtool", ""),
    BuildProfile::binary(
        "gnunet-namestore-dbtool",
        "gnunet-namestore-dbtool",
        "postgres",
    ),
    BuildProfile::binary(
        "gnunet-namestore-dbtool",
        "gnunet-namestore-dbtool",
        "sqlite",
    ),
    BuildProfile::binary("gnunet-service-peerstore", "gnunet-service-peerstore", ""),
    BuildProfile::binary("gnunet-namecache-cli", "gnunet-namecache", ""),
    BuildProfile::binary("gnunet-scrypt-command", "gnunet-scrypt", ""),
    BuildProfile::binary("gnunet-service-cadet", "gnunet-service-cadet", ""),
    BuildProfile::binary("gnunet-service-vpn", "gnunet-service-vpn", ""),
    BuildProfile::binary("gnunet-daemon-exit", "gnunet-daemon-exit", ""),
    BuildProfile::image_binary(node::image_node(node::NatHelpers::Omit)),
    BuildProfile::image_binary(node::image_node(node::NatHelpers::Include)),
    BuildProfile::library("gnunet-node-sdk", ""),
    BuildProfile::binary("gnunet-nat-cli", "gnunet-nat", ""),
    BuildProfile::binary("gnunet-nat-auto-cli", "gnunet-nat-auto", ""),
    BuildProfile::binary("gnunet-service-nat-auto", "gnunet-service-nat-auto", ""),
    BuildProfile::binary("gnunet-nat-server", "gnunet-nat-server", ""),
    BuildProfile::library("gnunet-udp-communicator-runtime", ""),
    BuildProfile::binary("gnunet-transport-node", "gnunet-transport-node", ""),
    BuildProfile::library("gnunet", "official-cadet-client"),
    BuildProfile::library("gnunet", "official-cadet-server"),
    BuildProfile::library("gnunet", "official-cadet-peer-engine"),
    BuildProfile::library("gnunet", "official-dht-client"),
    BuildProfile::library("gnunet", "official-dht-hello-offer"),
    BuildProfile::library("gnunet", "official-gns-client"),
    BuildProfile::library("gnunet", "official-fs-extraction"),
    BuildProfile::library("gnunet", "official-fs-network"),
];

const WINDOWS_PROFILES: &[BuildProfile] = if cfg!(windows) {
    &[
        BuildProfile::library("gnunet-service-runtime", "named-pipe"),
        BuildProfile::library("gnunet-service-runtime", "process"),
        BuildProfile::library("gnunet-windows-service-supervisor", ""),
        BuildProfile::library("gnunet", "official-windows-service-supervisor"),
    ]
} else {
    &[]
};

pub(crate) fn commands() -> Vec<Vec<&'static str>> {
    PROFILES
        .iter()
        .chain(WINDOWS_PROFILES)
        .map(BuildProfile::command)
        .chain(ISOLATED_LIBRARIES.iter().flat_map(|&(name, features)| {
            std::iter::once("")
                .chain(features.iter().copied())
                .map(move |feature| BuildProfile::library(name, feature).command())
        }))
        .chain(
            std::iter::once(BuildProfile::cli(""))
                .chain(
                    cli::GROUPS
                        .iter()
                        .map(|group| BuildProfile::cli(group.feature)),
                )
                .map(|profile| profile.command()),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_checks_cannot_unify_other_packages_or_development_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        for command in commands() {
            if command
                .windows(2)
                .filter(|pair| pair[0] == "--package")
                .count()
                != 1
                || !command.contains(&"--no-default-features")
                || !command.contains(&"--locked")
                || [
                    "--workspace",
                    "--all-targets",
                    "--tests",
                    "--examples",
                    "--all-features",
                ]
                .iter()
                .any(|flag| command.contains(flag))
                || command
                    .iter()
                    .filter(|flag| matches!(**flag, "--lib" | "--bin" | "--bins"))
                    .count()
                    != 1
                || command
                    .windows(2)
                    .any(|pair| pair[0] == "--features" && pair[1].is_empty())
            {
                return Err(format!("production profile lost isolation: {command:?}").into());
            }
        }
        let facade: Vec<_> = commands()
            .into_iter()
            .filter(|command| {
                command
                    .windows(2)
                    .any(|pair| pair == ["--package", "gnunet"])
            })
            .collect();
        if facade.iter().any(|command| {
            command
                .windows(2)
                .any(|pair| pair[0] == "--features" && pair[1].contains(','))
        }) {
            return Err("independent SDK entry points were unified into one profile".into());
        }
        Ok(())
    }
}
