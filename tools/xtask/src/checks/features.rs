//! Manifest feature contracts and the offline FS extraction profile.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{
    CheckResult, array, c_gnunet, field, inventory::policy, manifest_in_layer, members, metadata,
    metadata_args, production::facade,
};

pub(super) fn forbidden_feature(feature: &str) -> bool {
    feature == "no_std"
        || feature
            .split(['-', '_', '/', ':', '?'])
            .any(|part| matches!(part, "legacy" | "native" | "full"))
}
fn forbidden_forwarding(selection: &str) -> bool {
    // Cargo validates dep:name against the manifest. Dependency names belong to
    // the dependency policy, independently of removed feature-tier names.
    if selection.starts_with("dep:") {
        return false;
    }
    let feature = selection
        .split_once('/')
        .map_or(selection, |(_, feature)| feature);
    forbidden_feature(feature)
}
pub(super) fn check() -> CheckResult<()> {
    let meta = metadata()?;
    validate_features(&meta)?;
    crate::profiles::cli::validate_declarations(&meta)?;
    let facade = members(&meta)?
        .into_iter()
        .find(|package| package["name"] == facade::FACADE)
        .ok_or("facade absent")?;
    facade::validate_declarations(facade)?;
    validate_metadata_codec_boundary(&meta)?;
    check_fs_extraction_graphs()
}

/// Resolve each independent offline SDK entry point. Manifest feature spelling
/// alone cannot prove that an intermediate normal dependency stays offline.
fn check_fs_extraction_graphs() -> CheckResult<()> {
    for feature in ["host", "facade"] {
        let meta = metadata_args(&[
            "metadata",
            "--manifest-path",
            "tests/features/fs-extraction/Cargo.toml",
            "--format-version",
            "1",
            "--no-default-features",
            "--features",
            feature,
            "--locked",
            "--offline",
        ])?;
        validate_fs_extraction_graph(&meta, feature)?;
    }
    Ok(())
}

pub(super) fn validate_fs_extraction_graph(meta: &Value, feature: &str) -> CheckResult<()> {
    let packages: BTreeMap<_, _> = array(meta, "packages")?
        .iter()
        .map(|package| Ok((field(package, "id")?, package)))
        .collect::<CheckResult<_>>()?;
    let nodes: BTreeMap<_, _> = array(&meta["resolve"], "nodes")?
        .iter()
        .map(|node| Ok((field(node, "id")?, node)))
        .collect::<CheckResult<_>>()?;
    let root = field(&meta["resolve"], "root")?;
    let root_package = packages.get(root).ok_or("offline FS fixture root absent")?;
    let root_node = nodes.get(root).ok_or("offline FS fixture node absent")?;
    let root_features = array(root_node, "features")?;
    if !matches!(feature, "host" | "facade")
        || field(root_package, "name")? != "gnunet-fs-extraction-check"
        || root_features.len() != 1
        || root_features.first().and_then(Value::as_str) != Some(feature)
    {
        return Err("offline FS fixture must select exactly one SDK entry point".into());
    }
    let mut pending = vec![(root, Vec::new())];
    let mut visited = BTreeSet::new();
    let mut seen = BTreeSet::new();
    while let Some((id, mut path)) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let package = packages
            .get(id)
            .ok_or("offline FS resolved package absent")?;
        let node = nodes.get(id).ok_or("offline FS resolved node absent")?;
        let name = field(package, "name")?;
        let manifest = field(package, "manifest_path")?;
        path.push(name);
        let permitted_host = matches!(
            name,
            "gnunet-fs-host" | "gnunet-extractor-host" | "gnunet-native"
        );
        if (manifest_in_layer(manifest, "adapters") && !permitted_host)
            || manifest_in_layer(manifest, "apps")
            || c_gnunet(name)
            || matches!(
                name,
                "tokio"
                    | "async-io"
                    | "mio"
                    | "socket2"
                    | "gnunet-service-runtime"
                    | "gnunet-client-host"
                    | "gnunet-datastore-host"
            )
        {
            return Err(format!(
                "offline FS extraction production boundary violated: {}",
                path.join(" -> ")
            )
            .into());
        }
        if name == "gnunet-fs-host" {
            let features = array(node, "features")?;
            if !features.iter().any(|value| value == "extraction")
                || features.iter().any(|value| {
                    matches!(
                        value.as_str(),
                        Some("service" | "network" | "server" | "auto-share")
                    )
                })
            {
                return Err("offline FS host requires extraction without service features".into());
            }
        }
        if name == "gnunet-fs"
            && array(node, "features")?
                .iter()
                .any(|value| value == "walk-storage")
        {
            return Err("offline FS extraction must not enable recursive download storage".into());
        }
        if name == "gnunet"
            && !array(node, "features")?
                .iter()
                .any(|value| value == "official-fs-extraction")
        {
            return Err("offline FS facade extraction feature absent".into());
        }
        seen.insert(name);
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
                .ok_or("offline FS dependency package absent")?;
            let proc_macro = array(target, "targets")?.iter().any(|target| {
                target["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"))
            });
            if !proc_macro {
                pending.push((dependency_id, path.clone()));
            }
        }
    }
    for required in ["gnunet-fs-host", "gnunet-extractor-host"] {
        if !seen.contains(required) {
            return Err(format!("offline FS fixture omits required package: {required}").into());
        }
    }
    if (feature == "facade") != seen.contains("gnunet") {
        return Err("offline FS fixture selected the wrong SDK entry point".into());
    }
    Ok(())
}

fn validate_metadata_codec_boundary(meta: &Value) -> CheckResult<()> {
    let packages = members(meta)?;
    for (package_name, feature, expected) in [
        ("gnunet", "fs-codec", &["dep:gnunet-fs-codec"][..]),
        (
            "gnunet",
            "fs-compression",
            &["alloc", "fs-codec", "gnunet-fs-codec/alloc"][..],
        ),
        ("gnunet-fs-codec", "alloc", &["miniz_oxide/with-alloc"][..]),
        (
            "gnunet-compression",
            "alloc",
            &[
                "dep:gnunet-types",
                "dep:miniz_oxide",
                "miniz_oxide/with-alloc",
            ][..],
        ),
        (
            "gnunet-compression",
            "fixed-zlib",
            &["dep:gnunet-types", "dep:miniz_oxide"][..],
        ),
        (
            "gnunet-setu",
            "zlib",
            &[
                "alloc",
                "dep:gnunet-compression",
                "gnunet-compression/alloc",
            ][..],
        ),
    ] {
        let package = packages
            .iter()
            .find(|p| p["name"] == package_name)
            .ok_or("metadata codec package absent")?;
        let actual: BTreeSet<_> = package["features"][feature]
            .as_array()
            .ok_or("metadata codec feature absent")?
            .iter()
            .map(|v| v.as_str().ok_or("metadata codec feature member absent"))
            .collect::<Result<_, _>>()?;
        if actual != expected.iter().copied().collect() {
            return Err(format!(
                "metadata codec allocation boundary changed: {package_name}/{feature}"
            )
            .into());
        }
    }
    Ok(())
}
pub(super) fn validate_features(meta: &Value) -> CheckResult<()> {
    for package in members(meta)? {
        let name = field(package, "name")?;
        let features = package["features"]
            .as_object()
            .ok_or("features object absent")?;
        if let Some(profiles) = crate::profiles::library_features(name) {
            let operations = features
                .keys()
                .map(String::as_str)
                .filter(|&f| f != "default");
            let declared: BTreeSet<_> = operations.collect();
            let profiled: BTreeSet<_> = profiles.iter().copied().collect();
            if let Some(feature) = declared.difference(&profiled).next() {
                return Err(format!("{name}/{feature} has no isolated production build").into());
            }
            if let Some(feature) = profiled.difference(&declared).next() {
                return Err(format!("stale production build profile for {name}/{feature}").into());
            }
        }
        if name == facade::FACADE {
            if !features
                .get("default")
                .and_then(Value::as_array)
                .is_some_and(|defaults| defaults.as_slice() == [facade::PORTABLE])
                || !features.contains_key(facade::PORTABLE)
            {
                return Err("gnunet defaults must select only the portable API".into());
            }
        } else if let Some(defaults) = features.get("default") {
            let defaults = defaults.as_array().ok_or("default feature list absent")?;
            if !defaults.is_empty() {
                // App binaries may share code through an unpublished Rust
                // library. Public library storage/runtime tiers stay explicit.
                let targets = array(package, "targets")?;
                let private_app = policy(name)?.directory.starts_with("apps/")
                    && package["publish"].as_array().is_some_and(Vec::is_empty);
                let mut binary = false;
                for target in targets {
                    for kind in array(target, "kind")? {
                        match kind.as_str() {
                            Some("bin") => binary = true,
                            Some("lib") if private_app => {
                                if !array(target, "crate_types")?
                                    .iter()
                                    .all(|kind| matches!(kind.as_str(), Some("lib" | "rlib")))
                                {
                                    return Err(format!(
                                        "application defaults must not change exported libraries: {name}"
                                    )
                                    .into());
                                }
                            }
                            Some("test" | "bench" | "example" | "custom-build") => {}
                            _ => {
                                return Err(format!(
                                    "library default features must be empty: {name}"
                                )
                                .into());
                            }
                        }
                    }
                }
                if !binary
                    || defaults.iter().any(|selection| {
                        selection.as_str().is_none_or(|selection| {
                            selection == "default" || !features.contains_key(selection)
                        })
                    })
                {
                    return Err(format!(
                        "binary defaults must select local command features: {name}"
                    )
                    .into());
                }
            }
        }
        for (feature, dependencies) in features {
            if forbidden_feature(feature) {
                return Err(format!("removed private feature: {name}/{feature}").into());
            }
            for dependency in dependencies.as_array().ok_or("feature list absent")? {
                let dependency = dependency
                    .as_str()
                    .ok_or("feature member is not a string")?;
                if forbidden_forwarding(dependency) {
                    return Err(format!("private feature forwarding: {name}/{dependency}").into());
                }
            }
        }
    }
    Ok(())
}
