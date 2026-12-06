//! Dependency, feature, lint and resolved no-allocation architecture guards.
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::Path,
    process::Command,
};

type CheckResult<T> = Result<T, Box<dyn Error>>;

mod declared;
mod features;
mod inventory;
mod production;

use features::forbidden_feature;
use inventory::{POLICIES, policy};

pub(crate) fn embedded_targets() -> impl Iterator<Item = &'static str> {
    const TARGETS: &str = include_str!("../../../tests/embedded/targets.txt");
    const {
        assert!(
            !TARGETS.trim_ascii().is_empty(),
            "embedded checks require targets"
        )
    };
    TARGETS.split_ascii_whitespace()
}

/// Reuse the architecture inventory so new core packages enter portable CI.
/// The facade's host features are tested with the native workspace instead.
pub(crate) fn portable_packages() -> impl Iterator<Item = &'static str> {
    POLICIES
        .iter()
        .filter(|rule| rule.is_portable_leaf())
        .map(|rule| rule.name)
}

fn field<'a>(value: &'a Value, key: &str) -> CheckResult<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key}").into())
}
fn array<'a>(value: &'a Value, key: &str) -> CheckResult<&'a Vec<Value>> {
    value[key]
        .as_array()
        .ok_or_else(|| format!("missing array {key}").into())
}
fn cargo_stdout(args: &[&str]) -> CheckResult<Vec<u8>> {
    let output = Command::new("cargo").args(args).output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(output.stdout)
}
fn metadata_args(args: &[&str]) -> CheckResult<Value> {
    Ok(serde_json::from_slice(&cargo_stdout(args)?)?)
}
fn metadata() -> CheckResult<Value> {
    metadata_args(&["metadata", "--format-version", "1", "--no-deps", "--locked"])
}
fn members(meta: &Value) -> CheckResult<Vec<&Value>> {
    let ids = array(meta, "workspace_members")?;
    Ok(array(meta, "packages")?
        .iter()
        .filter(|package| ids.contains(&package["id"]))
        .collect())
}
fn c_gnunet(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace('_', "-");
    name.contains("libgnunet") || (name.contains("gnunet") && name.ends_with("-sys"))
}

fn manifest_in_layer(manifest: &str, layer: &str) -> bool {
    Path::new(manifest)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .is_some_and(|directory| directory == layer)
}

pub(crate) fn check_deps(root: Option<&str>) -> CheckResult<()> {
    declared::check(&metadata()?)?;
    production::check(root)
}

pub(crate) fn check_features() -> CheckResult<()> {
    features::check()
}

pub(crate) fn check_lints() -> CheckResult<()> {
    let meta = metadata()?;
    for package in members(&meta)? {
        let rule = policy(field(package, "name")?)?;
        let path = Path::new(field(package, "manifest_path")?);
        let manifest = fs::read_to_string(path)?;
        for required in [
            "[lints]\nworkspace = true",
            "edition.workspace = true",
            "rust-version.workspace = true",
        ] {
            if !manifest.contains(required) {
                return Err(format!("{} lacks {required}", path.display()).into());
            }
        }
        if rule.is_portable() {
            let library = fs::read_to_string(
                path.parent()
                    .ok_or("manifest parent absent")?
                    .join("src/lib.rs"),
            )?;
            validate_core_source(rule.name, &library)?;
        }
    }
    validate_core_source(
        "embedded noalloc fixture",
        &fs::read_to_string("tests/embedded/noalloc/src/lib.rs")?,
    )?;
    Ok(())
}
fn validate_core_source(name: &str, source: &str) -> CheckResult<()> {
    for required in ["#![no_std]", "#![forbid(unsafe_code)]"] {
        if !source.lines().any(|line| line.trim() == required) {
            return Err(format!("{name} lacks active {required}").into());
        }
    }
    Ok(())
}

/// Check the normal target dependency graph of the standalone noalloc fixture.
pub(crate) fn check_noalloc() -> CheckResult<()> {
    for target in embedded_targets() {
        let meta = metadata_args(&[
            "metadata",
            "--manifest-path",
            "tests/embedded/noalloc/Cargo.toml",
            "--format-version",
            "1",
            "--no-default-features",
            "--filter-platform",
            target,
            "--locked",
            "--offline",
        ])?;
        validate_noalloc_graph(&meta)?;
    }
    Ok(())
}
const REQUIRED_NOALLOC_CORE: &[&str] = &[
    "gnunet-direct-peer",
    "gnunet-transport-quic",
    "gnunet-transport-dv-crypto",
    "gnunet-unix-communicator",
    "gnunet-dns-interception",
    "gnunet-hostlist",
    "gnunet-testbed",
    "gnunet-pt",
    "gnunet-namestore",
    "gnunet-reclaim",
    "gnunet-reclaim-credentials",
    "gnunet-rest",
    "gnunet-gnsrecord-text",
    "gnunet-json",
    "gnunet-messenger",
    "gnunet-messenger-core",
    "gnunet-revocation",
    "gnunet-topology",
    "gnunet-nat",
    "gnunet-did",
    "gnunet-datacache",
    "gnunet-namecache",
    "gnunet-identity",
    "gnunet-regex",
    "gnunet-regex-service",
    "gnunet-vpn",
    "gnunet-exit",
    "gnunet-seti",
    "gnunet-setu",
    "gnunet-peerstore",
    "gnunet",
    "gnunet-cadet",
    "gnunet-fs-codec",
    "gnunet-fs",
    "gnunet-datastore",
    "gnunet-types",
    "gnunet-resources",
    "gnunet-wire",
    "gnunet-crypto",
    "gnunet-eddsa",
    "gnunet-hash",
    "gnunet-client",
    "gnunet-gnsrecord",
    "gnunet-gnscrypto",
    "gnunet-gns",
    "gnunet-hello",
    "gnunet-block",
    "gnunet-dns",
    "gnunet-idna",
    "gnunet-resolver-service-core",
    "gnunet-arm-core",
    "gnunet-arm-service-core",
    "gnunet-session-crypto",
    "gnunet-tcp-communicator-core",
    "gnunet-udp-communicator-core",
    "gnunet-dnsstub",
    "gnunet-statistics",
    "gnunet-nse",
    "gnunet-core",
    "gnunet-pils",
    "gnunet-transport",
];

fn validate_noalloc_graph(meta: &Value) -> CheckResult<()> {
    let packages: BTreeMap<_, _> = array(meta, "packages")?
        .iter()
        .map(|package| Ok((field(package, "id")?, package)))
        .collect::<CheckResult<_>>()?;
    let nodes: BTreeMap<_, _> = array(&meta["resolve"], "nodes")?
        .iter()
        .map(|node| Ok((field(node, "id")?, node)))
        .collect::<CheckResult<_>>()?;
    let root = field(&meta["resolve"], "root")?;
    let mut pending = vec![root];
    let mut visited = BTreeSet::new();
    let mut core = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let package = packages.get(id).ok_or("resolved package absent")?;
        let node = nodes.get(id).ok_or("resolved node absent")?;
        let name = field(package, "name")?;
        let path = field(package, "manifest_path")?;
        if manifest_in_layer(path, "adapters")
            || manifest_in_layer(path, "apps")
            || c_gnunet(name)
            || matches!(name, "tokio" | "async-io")
        {
            return Err(format!("noalloc graph includes platform package: {name}").into());
        }
        if name == "gnunet" || name.starts_with("gnunet-") {
            core.insert(name);
        }
        for feature in array(node, "features")? {
            let feature = feature.as_str().ok_or("resolved feature is not a string")?;
            if matches!(feature, "alloc" | "std" | "with-alloc") || forbidden_feature(feature) {
                return Err(format!("noalloc graph enables {name}/{feature}").into());
            }
        }
        for dependency in array(node, "deps")? {
            if !array(dependency, "dep_kinds")?
                .iter()
                .any(|kind| kind["kind"].is_null())
            {
                continue;
            }
            let dependency_id = field(dependency, "pkg")?;
            let target = packages
                .get(dependency_id)
                .ok_or("dependency package absent")?;
            let proc_macro = array(target, "targets")?.iter().any(|target| {
                target["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"))
            });
            if !proc_macro {
                pending.push(dependency_id);
            }
        }
    }
    for required in REQUIRED_NOALLOC_CORE {
        if !core.contains(required) {
            return Err(format!("noalloc fixture omits required core package: {required}").into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
