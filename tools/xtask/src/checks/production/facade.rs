//! Shared facade declarations and resolved production capability contracts.

mod catalog;

use self::catalog::{PROFILES, Profile};
use super::{ProductionBoundary, targets::TargetScope};
use crate::checks::{CheckResult, array, field, inventory::POLICIES};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::checks) const FACADE: &str = "gnunet";
pub(in crate::checks) const PORTABLE: &str = "portable";

const FOUNDATION: &[&str] = &[
    "gnunet-client",
    "gnunet-resources",
    "gnunet-types",
    "gnunet-wire",
];
const IPC_FOUNDATION: &[&str] = &[
    "gnunet-client-host",
    "gnunet-config",
    "gnunet-hash", // Shared runtime shortens long local socket paths with SHA-512.
    "gnunet-native",
    "gnunet-service-runtime",
];
const PROCESS: &[&str] = &[
    "gnunet-service-runtime/named-pipe",
    "gnunet-service-runtime/process",
    "gnunet-service-runtime/signals",
    "tokio/process",
    "tokio/signal",
];
const SERVICE_SHELL: &[&str] = &[
    "gnunet-service-startup",
    "gnunet-program-host/service-runtime",
];
const HOST_RUNTIMES: &[&str] = &["tokio", "async-io", "mio", "socket2"];

#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Foundation,
    Portable,
    Client,
    CompactClient,
    Orchestrator,
}

impl Purpose {
    pub(super) fn permits_package(self, name: &str, owner: Option<&str>) -> bool {
        match self {
            Self::Foundation => name == FACADE || FOUNDATION.contains(&name),
            Self::CompactClient => {
                name == FACADE
                    || owner == Some(name)
                    || FOUNDATION.contains(&name)
                    || IPC_FOUNDATION.contains(&name)
                    || !POLICIES.iter().any(|policy| policy.name == name)
            }
            _ => true,
        }
    }

    pub(super) fn exclusions(self) -> impl Iterator<Item = &'static str> {
        POLICIES
            .iter()
            .filter(move |policy| matches!(self, Self::Portable) && !policy.is_portable())
            .map(|policy| policy.name)
            .chain(
                HOST_RUNTIMES
                    .iter()
                    .copied()
                    .filter(move |_| matches!(self, Self::Portable)),
            )
            .chain(
                PROFILES
                    .iter()
                    .flat_map(|profile| profile.server_only.iter().copied())
                    .filter(move |_| self.is_client()),
            )
            .chain(
                SERVICE_SHELL
                    .iter()
                    .copied()
                    .filter(move |_| self.is_client()),
            )
            .chain(
                PROCESS
                    .iter()
                    .copied()
                    .filter(move |_| matches!(self, Self::Client | Self::CompactClient)),
            )
            .chain(std::iter::once("argon2").filter(move |_| matches!(self, Self::CompactClient)))
    }

    const fn is_client(self) -> bool {
        matches!(
            self,
            Self::Client | Self::CompactClient | Self::Orchestrator
        )
    }
}

pub(super) fn boundaries() -> impl Iterator<Item = ProductionBoundary> {
    let minimal = ProductionBoundary::new(FACADE, &[], &[])
        .with_features("")
        .on(TargetScope::Combined)
        .facade(Purpose::Foundation, None);
    let portable = ProductionBoundary::new(FACADE, &[], &["gnunet/std", "gnunet/alloc"])
        .on(TargetScope::Combined)
        .facade(Purpose::Portable, None);
    [
        minimal,
        portable,
        ProductionBoundary::new(FACADE, FOUNDATION, &[])
            .with_features("")
            .on(TargetScope::All),
        ProductionBoundary::new(FACADE, &["gnunet/portable"], &[]).on(TargetScope::All),
    ]
    .into_iter()
    .chain(PROFILES.iter().map(Profile::boundary))
}

pub(in crate::checks) fn validate_declarations(facade: &Value) -> CheckResult<()> {
    let features = feature_map(facade)?;
    validate_coverage(features)?;
    validate_foundation(array(facade, "dependencies")?)?;
    let declarations = Declarations::new(facade, features)?;
    for profile in PROFILES {
        profile.validate_wiring(&declarations)?;
    }
    Ok(())
}

fn validate_foundation(dependencies: &[Value]) -> CheckResult<()> {
    // A combined Cargo tree cannot distinguish a Windows-only edge from
    // the unconditional declaration needed by the portable public API.
    for &name in FOUNDATION {
        if !dependencies.iter().any(|dep| {
            dep["name"] == name
                && dep["kind"].is_null()
                && dep["target"].is_null()
                && dep["optional"] == false
        }) {
            return Err(format!(
                "facade foundation requires an unconditional normal dependency on {name}"
            )
            .into());
        }
    }
    Ok(())
}

fn validate_coverage(features: &Map<String, Value>) -> CheckResult<()> {
    let mut profiles = BTreeSet::new();
    for profile in PROFILES {
        if !profiles.insert(profile.name) {
            return Err(format!("duplicate facade profile: {}", profile.name).into());
        }
    }
    for name in features.keys() {
        if name.starts_with("official-")
            && name.ends_with("-client")
            && !profiles.contains(name.as_str())
        {
            return Err(format!("facade client without an isolation profile: {name}").into());
        }
    }
    Ok(())
}

fn feature_map(facade: &Value) -> CheckResult<&Map<String, Value>> {
    facade["features"]
        .as_object()
        .ok_or_else(|| "facade features absent".into())
}

struct Declarations<'a> {
    features: &'a Map<String, Value>,
    hosts: BTreeMap<&'a str, &'a str>,
}

impl<'a> Declarations<'a> {
    fn new(facade: &'a Value, features: &'a Map<String, Value>) -> CheckResult<Self> {
        let mut hosts = BTreeMap::new();
        for dependency in array(facade, "dependencies")? {
            let name = field(dependency, "name")?;
            if POLICIES
                .iter()
                .any(|policy| policy.name == name && !policy.is_portable())
            {
                let key = dependency["rename"].as_str().unwrap_or(name);
                if let Some(alias) = [name, key]
                    .into_iter()
                    .find(|alias| features.contains_key(*alias))
                {
                    return Err(format!("facade feature {alias} exposes the native dependency {name}; use its public capability").into());
                }
                hosts.insert(key, name);
            }
        }
        Ok(Self { features, hosts })
    }

    fn selections(&self, feature: &str) -> CheckResult<impl Iterator<Item = CheckResult<&'a str>>> {
        Ok(self
            .features
            .get(feature)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("facade feature absent: {feature}"))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| "facade feature is not a string".into())
            }))
    }

    fn validate_selection(&self, feature: &str, expected: &BTreeSet<&str>) -> CheckResult<()> {
        let actual = self
            .selections(feature)?
            .collect::<CheckResult<BTreeSet<_>>>()?;
        if &actual != expected {
            return Err(format!(
                "facade profile {feature}: expected {expected:?}; selected {actual:?}"
            )
            .into());
        }
        Ok(())
    }

    fn validate_hosts(
        &self,
        profile: &str,
        expected: impl Iterator<Item = &'static str>,
    ) -> CheckResult<()> {
        let mut pending = vec![profile];
        let mut seen = BTreeSet::new();
        let mut active = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name) {
                continue;
            }
            for selection in self.selections(name)? {
                let selection = selection?;
                if let Some(dep) = selection.strip_prefix("dep:") {
                    active.extend(self.hosts.get(dep).copied());
                } else if let Some((dep, _)) = selection.split_once('/') {
                    // Weak forwarding modifies a selected host without activating it.
                    if !dep.ends_with('?') {
                        active.extend(self.hosts.get(dep).copied());
                    }
                } else if self.features.contains_key(selection) {
                    pending.push(selection);
                }
            }
        }
        if active != expected.collect() {
            return Err(format!(
                "facade profile {profile} selects unexpected host adapters: {active:?}"
            )
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(in crate::checks) fn validate_profile(facade: &Value, feature: &str) -> CheckResult<()> {
    let declarations = Declarations::new(facade, feature_map(facade)?)?;
    let profile = PROFILES
        .iter()
        .find(|p| p.name == feature)
        .ok_or("unknown facade profile")?;
    profile.validate_wiring(&declarations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn optional_dev_and_target_edges_cannot_supply_the_portable_api() -> CheckResult<()> {
        let mut declarations: Vec<_> = FOUNDATION
            .iter()
            .map(|name| json!({"name":name, "kind":null, "target":null, "optional":false}))
            .collect();
        validate_foundation(&declarations)?;
        let base = declarations.pop().ok_or("empty facade foundation")?;
        for (field, value) in [
            ("kind", json!("dev")),
            ("target", json!("cfg(windows)")),
            ("optional", json!(true)),
        ] {
            let mut dep = base.clone();
            dep[field] = value;
            declarations.push(dep);
        }
        if validate_foundation(&declarations).is_ok() {
            return Err(
                "conditional and development declarations supplied the portable API".into(),
            );
        }
        Ok(())
    }
}
