//! Architecture checks over all declared workspace dependency edges.

mod closures;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry},
    path::Path,
};

use serde_json::Value;

use super::{
    CheckResult, array, c_gnunet, field, forbidden_feature,
    inventory::{DEVELOPMENT_ONLY, POLICIES, Policy, policy, validate_layer_edge},
};

pub(super) fn check(meta: &Value) -> CheckResult<()> {
    let graph = Graph::read(meta)?;
    graph.validate()?;
    graph.validate_permissions_used()?;
    graph.validate_feature_contracts()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Normal,
    Development,
    Build,
}

impl Kind {
    fn read(edge: &Value) -> CheckResult<Self> {
        match edge.get("kind") {
            Some(Value::Null) => Ok(Self::Normal),
            Some(Value::String(kind)) if kind == "dev" => Ok(Self::Development),
            Some(Value::String(kind)) if kind == "build" => Ok(Self::Build),
            _ => Err(format!("invalid Cargo dependency kind on {}", field(edge, "name")?).into()),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Development => "development",
            Self::Build => "build",
        }
    }
}

#[derive(Clone, Copy)]
enum Destination {
    Workspace(&'static Policy),
    External,
}

struct Dependency<'meta> {
    name: &'meta str,
    alias: &'meta str,
    target: Option<&'meta str>,
    destination: Destination,
    kind: Kind,
    optional: bool,
    features: Vec<&'meta str>,
}

impl<'meta> Dependency<'meta> {
    fn read(
        edge: &'meta Value,
        owner: &Policy,
        members: &BTreeMap<&str, Manifest<'_>>,
    ) -> CheckResult<Self> {
        // Cargo's package name is independent of a local rename. Verify the
        // path as well: a registry or excluded crate can reuse that name.
        let name = field(edge, "name")?;
        let path = edge
            .get("path")
            .map(|path| {
                path.as_str()
                    .map(Path::new)
                    .ok_or("dependency path is not a string")
            })
            .transpose()?;
        let destination = if let Some(target) = members.get(name) {
            if path != Some(target.directory) || !edge["source"].is_null() {
                return Err(format!(
                    "dependency {} -> {name} must select the workspace member at {}",
                    owner.name, target.policy.directory
                )
                .into());
            }
            Destination::Workspace(target.policy)
        } else if let Some(path) = path {
            return Err(format!(
                "dependency {} -> {name} selects an undeclared local package at {}",
                owner.name,
                path.display()
            )
            .into());
        } else {
            Destination::External
        };
        let mut features = array(edge, "features")?
            .iter()
            .map(|feature| feature.as_str().ok_or("dependency feature is not a string"))
            .collect::<Result<Vec<_>, _>>()?;
        if edge["uses_default_features"] == true
            && members
                .get(name)
                .is_some_and(|m| m.value["features"].get("default").is_some())
        {
            features.push("default");
        }
        Ok(Self {
            name,
            alias: edge["rename"].as_str().unwrap_or(name),
            target: edge["target"].as_str(),
            destination,
            kind: Kind::read(edge)?,
            optional: edge["optional"]
                .as_bool()
                .ok_or("invalid dependency optional flag")?,
            features,
        })
    }
}

struct Manifest<'meta> {
    policy: &'static Policy,
    directory: &'meta Path,
    value: &'meta Value,
}

struct Member<'meta> {
    policy: &'static Policy,
    links: Option<&'meta str>,
    dependencies: Vec<Dependency<'meta>>,
    forwarded: Forwarded<'meta>,
}

// Dependency alias -> local feature -> features requested from that dependency.
type Forwarded<'a> = BTreeMap<&'a str, BTreeMap<&'a str, BTreeSet<&'a str>>>;

fn forwarding(package: &Value) -> CheckResult<Forwarded<'_>> {
    let mut by_alias = Forwarded::new();
    let mut parents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let features = package["features"]
        .as_object()
        .ok_or("package feature table absent")?;
    for (local, selections) in features {
        for selection in selections.as_array().ok_or("feature selections absent")? {
            let name = selection.as_str().ok_or("invalid feature selection")?;
            if let Some((alias, requested)) = name.split_once('/') {
                by_alias
                    .entry(alias.strip_suffix('?').unwrap_or(alias))
                    .or_default()
                    .entry(local.as_str())
                    .or_default()
                    .insert(requested);
            } else if features.contains_key(name) {
                parents.entry(name).or_default().push(local.as_str());
            }
        }
    }
    for locals in by_alias.values_mut() {
        let mut pending: VecDeque<_> = locals
            .iter()
            .flat_map(|(&local, requested)| requested.iter().map(move |&feature| (local, feature)))
            .collect();
        while let Some((child, feature)) = pending.pop_front() {
            for &parent in parents.get(child).into_iter().flatten() {
                if locals.entry(parent).or_default().insert(feature) {
                    pending.push_back((parent, feature));
                }
            }
        }
    }
    Ok(by_alias)
}

impl Member<'_> {
    fn require_permissions_used(&self, permissions: &[&str], kind: Kind) -> CheckResult<()> {
        if let Some(dependency) = permissions.iter().find(|name| {
            !self
                .dependencies
                .iter()
                .any(|edge| edge.name == **name && edge.kind == kind)
        }) {
            return Err(format!(
                "stale {} dependency permission {} -> {dependency}",
                kind.name(),
                self.policy.name,
            )
            .into());
        }
        Ok(())
    }
}

pub(super) struct Graph<'meta> {
    members: BTreeMap<&'static str, Member<'meta>>,
}

impl<'meta> Graph<'meta> {
    /// Validate normal declarations independently of whether this target or optional
    /// dependency was active in a selected Cargo tree. Dev-only aliases are skipped.
    pub(super) fn validate_feature_contracts(&self) -> CheckResult<()> {
        let contracts = super::production::ConsumerContracts::new();
        let mut errors = Vec::new();
        for (owner, member) in &self.members {
            for edge in member
                .dependencies
                .iter()
                .filter(|e| e.kind == Kind::Normal)
            {
                if let Err(error) = contracts.check_edge(
                    owner,
                    edge.name,
                    &edge.features,
                    member.forwarded.get(edge.alias),
                ) {
                    let context = edge
                        .target
                        .map_or(String::new(), |target| format!(" on {target}"));
                    errors.push(format!("{error}{context}"));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n").into())
        }
    }

    pub(super) fn read(meta: &'meta Value) -> CheckResult<Self> {
        let root = Path::new(field(meta, "workspace_root")?);
        let mut by_id = BTreeMap::new();
        for package in array(meta, "packages")? {
            let id = field(package, "id")?;
            if by_id.insert(id, package).is_some() {
                return Err(format!("duplicate Cargo package ID: {id}").into());
            }
        }
        let mut workspace = BTreeMap::new();
        for id in array(meta, "workspace_members")? {
            let id = id.as_str().ok_or("workspace member ID is not a string")?;
            let package = by_id
                .remove(id)
                .ok_or_else(|| format!("missing or duplicate Cargo workspace member: {id}"))?;
            let name = field(package, "name")?;
            let rule = policy(name)?;
            let manifest_path = Path::new(field(package, "manifest_path")?);
            if manifest_path != root.join(rule.directory).join("Cargo.toml")
                || !package["source"].is_null()
            {
                return Err(
                    format!("package is outside its architecture directory: {name}").into(),
                );
            }
            let manifest = Manifest {
                policy: rule,
                directory: manifest_path.parent().ok_or("manifest directory absent")?,
                value: package,
            };
            if workspace.insert(rule.name, manifest).is_some() {
                return Err(format!("duplicate workspace package: {name}").into());
            }
        }
        for rule in POLICIES {
            if !workspace.contains_key(rule.name) {
                return Err(format!("required workspace package absent: {}", rule.name).into());
            }
        }
        let members = workspace
            .iter()
            .map(|(&name, manifest)| {
                let dependencies = array(manifest.value, "dependencies")?
                    .iter()
                    .map(|edge| Dependency::read(edge, manifest.policy, &workspace))
                    .collect::<CheckResult<_>>()?;
                let member = Member {
                    policy: manifest.policy,
                    links: manifest.value["links"].as_str(),
                    dependencies,
                    forwarded: forwarding(manifest.value)?,
                };
                Ok((name, member))
            })
            .collect::<CheckResult<_>>()?;
        Ok(Self { members })
    }

    pub(super) fn validate(&self) -> CheckResult<()> {
        for member in self.members.values() {
            let rule = member.policy;
            if member.links.is_some_and(c_gnunet) {
                return Err(format!("{}: production libgnunet FFI is forbidden", rule.name).into());
            }
            for edge in &member.dependencies {
                if let Destination::Workspace(target) = edge.destination {
                    validate_layer_edge(rule, target)?;
                }
                if c_gnunet(edge.name) || !permits(rule, edge.name, edge.destination, edge.kind) {
                    return Err(format!(
                        "forbidden {} dependency {} -> {}",
                        edge.kind.name(),
                        rule.name,
                        edge.name,
                    )
                    .into());
                }
                if let Some(feature) = edge
                    .features
                    .iter()
                    .find(|feature| forbidden_feature(feature))
                {
                    return Err(format!(
                        "removed private feature requested: {}/{feature}",
                        rule.name
                    )
                    .into());
                }
                if rule.is_facade()
                    && matches!(edge.destination, Destination::Workspace(target) if !target.is_portable())
                    && (!edge.optional || edge.kind != Kind::Normal)
                {
                    return Err(format!(
                        "public facade host dependency {} must be optional and normal",
                        edge.name
                    )
                    .into());
                }
            }
        }
        self.validate_service_composition()?;
        self.validate_generic_runtime_boundary()?;
        self.validate_shared_io_boundaries()
    }

    fn validate_permissions_used(&self) -> CheckResult<()> {
        for member in self.members.values() {
            member.require_permissions_used(member.policy.dependencies, Kind::Normal)?;
        }
        for &(owner, permissions) in DEVELOPMENT_ONLY {
            let member = self
                .members
                .get(owner)
                .ok_or_else(|| format!("stale development dependency owner {owner}"))?;
            member.require_permissions_used(permissions, Kind::Development)?;
        }
        Ok(())
    }

    /// Check optional and platform-specific normal dependencies without
    /// conflating build-time tools or test fixtures with runtime linkage.
    fn reject_normal_path(
        &self,
        root: &'static str,
        message: &str,
        mut rejects: impl FnMut(&str) -> bool,
    ) -> CheckResult<()> {
        let mut pending = VecDeque::from([root]);
        let mut parents = BTreeMap::from([(root, root)]);
        while let Some(name) = pending.pop_front() {
            let member = self
                .members
                .get(name)
                .ok_or_else(|| format!("dependency boundary package absent: {name}"))?;
            for edge in &member.dependencies {
                if edge.kind != Kind::Normal {
                    continue;
                }
                let Destination::Workspace(target) = edge.destination else {
                    continue;
                };
                let next = target.name;
                let Entry::Vacant(entry) = parents.entry(next) else {
                    continue;
                };
                entry.insert(name);
                if rejects(next) {
                    let mut path = vec![next];
                    let mut parent = name;
                    while parent != root {
                        path.push(parent);
                        parent = parents[parent];
                    }
                    path.push(root);
                    path.reverse();
                    return Err(format!("{message}: {}", path.join(" -> ")).into());
                }
                pending.push_back(next);
            }
        }
        Ok(())
    }
}

fn permits(rule: &Policy, name: &str, destination: Destination, kind: Kind) -> bool {
    let development_only = matches!(destination, Destination::Workspace(target) if target.is_test_support())
        || DEVELOPMENT_ONLY
            .iter()
            .any(|&(owner, permissions)| owner == rule.name && permissions.contains(&name));
    match kind {
        Kind::Normal => !development_only && rule.dependencies.contains(&name),
        Kind::Development => development_only || rule.dependencies.contains(&name),
        // Workspace build scripts use only the standard library. New build
        // dependencies need their own explicit permission, separate from runtime.
        Kind::Build => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_permission_does_not_override_development_scope() -> CheckResult<()> {
        let rule = Policy {
            name: "gnunet-secretsharing-client-host",
            directory: "adapters/secretsharing-client-std",
            dependencies: &["gnunet-secretsharing", "gnunet-test-fixtures"],
        };
        for dependency in rule.dependencies {
            let target = Destination::Workspace(policy(dependency)?);
            if !permits(&rule, dependency, target, Kind::Development)
                || permits(&rule, dependency, target, Kind::Build)
                || permits(&rule, dependency, target, Kind::Normal)
            {
                return Err(format!(
                    "ordinary permission changed development scope for {dependency}"
                )
                .into());
            }
        }
        Ok(())
    }

    #[test]
    fn a_permission_requires_a_declaration_of_the_same_kind() -> CheckResult<()> {
        let rule = policy("gnunet-crypto")?;
        for declared in [Kind::Development, Kind::Normal] {
            let member = Member {
                policy: rule,
                links: None,
                forwarded: Forwarded::new(),
                dependencies: vec![Dependency {
                    name: "sha2",
                    alias: "sha2",
                    target: None,
                    destination: Destination::External,
                    kind: declared,
                    optional: false,
                    features: Vec::new(),
                }],
            };
            for required in [Kind::Development, Kind::Normal] {
                let result = member.require_permissions_used(&["sha2"], required);
                if result.is_ok() != (declared == required) {
                    return Err(format!(
                        "{} sha2 declaration disagrees with {} permission: {result:?}",
                        declared.name(),
                        required.name(),
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
}
