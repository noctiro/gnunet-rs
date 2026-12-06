//! Command groups checked separately by both native builds and dependency policy.

use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
};

pub(crate) const PACKAGE: &str = "gnunet-cli";

#[derive(Clone, Copy)]
pub(crate) enum ForegroundChannel {
    ServiceClient,
    StatisticsClient,
}

#[derive(Clone, Copy)]
pub(crate) enum Lifecycle {
    ExplicitEndpoint,
    ConfiguredClient,
    BoundedOutput,
    Foreground(ForegroundChannel),
}

pub(crate) struct CommandGroup {
    pub(crate) feature: &'static str,
    pub(crate) lifecycle: Lifecycle,
    binaries: &'static [&'static str],
}

impl CommandGroup {
    const fn new(
        feature: &'static str,
        lifecycle: Lifecycle,
        binaries: &'static [&'static str],
    ) -> Self {
        Self {
            feature,
            lifecycle,
            binaries,
        }
    }
}

pub(crate) const GROUPS: &[CommandGroup] = {
    use Lifecycle::*;
    &[
        CommandGroup::new("cadet", ExplicitEndpoint, &[]),
        CommandGroup::new("did", ConfiguredClient, &["gnunet-did"]),
        CommandGroup::new(
            "fs",
            BoundedOutput,
            &[
                "gnunet-download",
                "gnunet-fs",
                "gnunet-publish",
                "gnunet-search",
                "gnunet-unindex",
            ],
        ),
        CommandGroup::new("identity", ConfiguredClient, &["gnunet-identity"]),
        CommandGroup::new(
            "namestore",
            ConfiguredClient,
            &["gnunet-namestore", "gnunet-namestore-zonefile"],
        ),
        CommandGroup::new("peerstore", ExplicitEndpoint, &[]),
        CommandGroup::new("reclaim", ConfiguredClient, &["gnunet-reclaim"]),
        CommandGroup::new("regex", ConfiguredClient, &["gnunet-regex"]),
        CommandGroup::new("revocation", ConfiguredClient, &["gnunet-revocation"]),
        CommandGroup::new(
            "statistics",
            Foreground(ForegroundChannel::StatisticsClient),
            &["gnunet-statistics"],
        ),
        CommandGroup::new(
            "transport",
            Foreground(ForegroundChannel::ServiceClient),
            &["gnunet-transport"],
        ),
        CommandGroup::new("vpn", ConfiguredClient, &["gnunet-vpn"]),
    ]
};

pub(crate) fn binaries() -> impl Iterator<Item = (&'static str, Option<&'static str>)> {
    std::iter::once((PACKAGE, None)).chain(GROUPS.iter().flat_map(|group| {
        group
            .binaries
            .iter()
            .map(|&name| (name, Some(group.feature)))
    }))
}

pub(crate) fn validate_declarations(meta: &Value) -> Result<(), Box<dyn Error>> {
    let package = meta["packages"]
        .as_array()
        .and_then(|packages| packages.iter().find(|package| package["name"] == PACKAGE))
        .ok_or("CLI package absent from Cargo metadata")?;
    let features = package["features"]
        .as_object()
        .ok_or("CLI features absent from Cargo metadata")?;
    let defaults = features
        .get("default")
        .and_then(Value::as_array)
        .ok_or("CLI command groups absent from Cargo metadata")?;
    let declared: BTreeSet<_> = defaults.iter().filter_map(Value::as_str).collect();
    let profiled: BTreeSet<_> = GROUPS.iter().map(|group| group.feature).collect();
    if declared != profiled || declared.len() != defaults.len() || profiled.len() != GROUPS.len() {
        return Err(format!(
            "CLI default groups and isolated profiles differ: default {declared:?}; profiles {profiled:?}"
        )
        .into());
    }
    validate_group_links(features, &profiled)?;

    validate_binaries(
        package["targets"]
            .as_array()
            .ok_or("CLI targets absent from Cargo metadata")?,
    )
}

fn validate_binaries(targets: &[Value]) -> Result<(), Box<dyn Error>> {
    let mut expected = BTreeMap::new();
    for (name, owner) in binaries() {
        if expected.insert(name, owner).is_some() {
            return Err(
                format!("CLI binary {name} has multiple owners in the command catalog").into(),
            );
        }
    }
    for binary in targets.iter().filter(|target| {
        target["kind"]
            .as_array()
            .is_some_and(|kind| kind.iter().any(|value| value == "bin"))
    }) {
        let name = binary["name"].as_str().ok_or("CLI binary name absent")?;
        let owner = expected
            .remove(name)
            .ok_or_else(|| format!("unexpected CLI binary {name}"))?;
        let required = binary["required-features"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let valid = match (owner, required) {
            (None, []) => true,
            (Some(owner), [actual]) => actual.as_str() == Some(owner),
            _ => false,
        };
        if !valid {
            return Err(format!(
                "CLI binary {name}: expected required-features {:?}, got {required:?}",
                owner.as_slice()
            )
            .into());
        }
    }
    if !expected.is_empty() {
        return Err(format!(
            "missing CLI binaries: {}",
            expected.into_keys().collect::<Vec<_>>().join(", ")
        )
        .into());
    }
    Ok(())
}

fn validate_group_links(
    features: &Map<String, Value>,
    groups: &BTreeSet<&str>,
) -> Result<(), Box<dyn Error>> {
    for &root in groups {
        let mut pending = vec![root];
        let mut visited = BTreeSet::new();
        while let Some(feature) = pending.pop() {
            if !visited.insert(feature) {
                continue;
            }
            if feature != root && (feature == "default" || groups.contains(feature)) {
                return Err(format!("isolated CLI group {root} also selects {feature}").into());
            }
            // Cargo distinguishes local features from dependency feature requests
            // (dep:package, package/feature, or package?/feature).
            if let Some(local) = features.get(feature).and_then(Value::as_array) {
                pending.extend(local.iter().filter_map(Value::as_str));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets() -> Vec<Value> {
        binaries()
            .map(|(name, owner)| {
                serde_json::json!({
                    "kind": ["bin"], "name": name, "required-features": owner.as_slice()
                })
            })
            .collect()
    }

    #[test]
    fn installed_commands_must_match_their_owning_group() -> Result<(), Box<dyn Error>> {
        let mut targets = targets();
        validate_binaries(&targets)?;
        let download = targets
            .iter_mut()
            .find(|target| target["name"] == "gnunet-download")
            .ok_or("download missing from catalog")?;
        download["required-features"] = serde_json::json!(["namestore"]);
        let error = validate_binaries(&targets)
            .err()
            .ok_or("misclassified download accepted")?;
        if !error
            .to_string()
            .contains("gnunet-download: expected required-features [\"fs\"]")
        {
            return Err(format!("wrong ownership diagnostic: {error}").into());
        }
        Ok(())
    }

    #[test]
    fn deleted_installed_commands_are_reported() -> Result<(), Box<dyn Error>> {
        let mut targets = targets();
        targets.retain(|target| target["name"] != "gnunet-namestore-zonefile");
        let error = validate_binaries(&targets)
            .err()
            .ok_or("deleted zonefile command accepted")?;
        if error.to_string() != "missing CLI binaries: gnunet-namestore-zonefile" {
            return Err(format!("wrong missing-command diagnostic: {error}").into());
        }
        Ok(())
    }

    #[test]
    fn a_shared_client_does_not_select_its_command_group() -> Result<(), Box<dyn Error>> {
        let groups = BTreeSet::from(["namestore", "identity"]);
        let mut features = Map::from_iter([
            ("namestore".into(), serde_json::json!(["lookup"])),
            (
                "lookup".into(),
                serde_json::json!(["gnunet/official-identity-client"]),
            ),
        ]);
        validate_group_links(&features, &groups)?;
        features.insert("lookup".into(), serde_json::json!(["identity"]));
        let error = validate_group_links(&features, &groups)
            .err()
            .ok_or("NAMESTORE implicitly activated the IDENTITY command")?;
        if error.to_string() != "isolated CLI group namestore also selects identity" {
            return Err(format!("wrong command isolation diagnostic: {error}").into());
        }
        Ok(())
    }
}
