mod declared_features;

use super::*;
use super::{
    features::{validate_features, validate_fs_extraction_graph},
    production::facade::{validate_declarations, validate_profile},
};
use declared::Graph;
use inventory::{DEVELOPMENT_ONLY, Policy, validate_layer_edge};
#[test]
fn service_layers_reject_facades_even_when_an_edge_is_allowlisted() -> CheckResult<()> {
    let service = Policy {
        name: "renamed-daemon",
        directory: "apps/gnunet-service-example",
        dependencies: &["gnunet"],
    };
    if validate_layer_edge(&service, policy("gnunet")?).is_ok() {
        return Err("allowlist overrode the service composition boundary".into());
    }
    validate_layer_edge(&service, policy("gnunet-statistics")?)?;
    for owner in ["gnunet-daemon-hostlist", "gnunet-dht-client-host"] {
        if validate_layer_edge(policy(owner)?, policy("gnunet")?).is_ok() {
            return Err(format!("{owner} can depend on the facade it helps implement").into());
        }
    }
    validate_layer_edge(policy("gnunet-cli")?, policy("gnunet")?)?;
    for kind in [Value::Null, "dev".into(), "build".into()] {
        let mut meta = fixture();
        let package = meta["packages"]
            .as_array_mut()
            .ok_or("packages absent")?
            .iter_mut()
            .find(|package| package["name"] == "gnunet-service-statistics")
            .ok_or("service absent")?;
        package["dependencies"] = serde_json::json!([{
            "name":"gnunet","rename":"sdk_alias","kind":kind,
            "target":"cfg(windows)","optional":true,"features":[]
        }]);
        let error = validate_dependencies(&mut meta)
            .err()
            .ok_or("service facade edge accepted")?;
        if !error.to_string().contains("rather than the public facade") {
            return Err(format!("service edge failed through the wrong boundary: {error}").into());
        }
    }
    Ok(())
}
#[test]
fn service_composition_rejects_optional_transitive_facades_on_other_targets() -> CheckResult<()> {
    for kind in [Value::Null, "dev".into(), "build".into()] {
        let mut meta = fixture();
        for (owner, dependency, edge_kind) in [
            (
                "gnunet-service-statistics",
                "gnunet-program-host",
                Value::Null,
            ),
            ("gnunet-program-host", "gnunet", kind.clone()),
        ] {
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|package| package["name"] == owner)
                .ok_or("edge owner absent")?;
            package["dependencies"] = serde_json::json!([{
                "name":dependency,"rename":"library_alias","kind":edge_kind,
                "target":"cfg(windows)","optional":true,"features":[]
            }]);
        }
        if fixture_graph(&mut meta)
            .and_then(|graph| graph.validate_service_composition())
            .is_ok()
            == kind.is_null()
        {
            return Err("service production closure misclassified a transitive edge".into());
        }
    }
    Ok(())
}
fn fixture() -> Value {
    let packages: Vec<_> = POLICIES
        .iter()
        .map(|rule| {
            let features = if rule.name == "gnunet" {
                serde_json::json!({"default":["portable"], "portable":[]})
            } else if let Some(features) = crate::profiles::library_features(rule.name) {
                features
                    .iter()
                    .map(|&op| (op.to_owned(), serde_json::json!([])))
                    .collect::<serde_json::Map<_, _>>()
                    .into()
            } else {
                serde_json::json!({"default":[]})
            };
            serde_json::json!({
                "id":rule.name,
                "name":rule.name,
                "manifest_path":format!("/workspace/{}/Cargo.toml",rule.directory),
                "features":features,
                "dependencies":[],
                "links":null
            })
        })
        .collect();
    serde_json::json!({"workspace_root":"/workspace","workspace_members":packages.iter().map(|p|p["id"].clone()).collect::<Vec<_>>(),"packages":packages})
}
fn fixture_graph(meta: &mut Value) -> CheckResult<Graph<'_>> {
    let root = field(meta, "workspace_root")?.to_owned();
    for package in meta["packages"].as_array_mut().ok_or("packages absent")? {
        for edge in package["dependencies"]
            .as_array_mut()
            .ok_or("dependencies absent")?
        {
            if let Ok(rule) = policy(field(edge, "name")?)
                && edge.get("path").is_none()
            {
                edge["path"] = format!("{root}/{}", rule.directory).into();
            }
        }
    }
    Graph::read(meta)
}

fn validate_dependencies(meta: &mut Value) -> CheckResult<()> {
    fixture_graph(meta)?.validate()
}

#[test]
fn declaration_edges_must_use_workspace_member_paths() -> CheckResult<()> {
    let directory = "/workspace/crates/gnunet-types";
    for (path, source, accepted) in [
        (None, Some("registry+https://registry.invalid"), false),
        (Some("/workspace/excluded/gnunet-types"), None, false),
        (Some(directory), Some("git+https://example.invalid"), false),
        (Some(directory), None, true),
    ] {
        let mut meta = fixture();
        let owner = meta["packages"]
            .as_array_mut()
            .ok_or("packages absent")?
            .iter_mut()
            .find(|package| package["name"] == "gnunet-wire")
            .ok_or("wire package absent")?;
        let mut edge = serde_json::json!({
            "name": "gnunet-types", "rename": "types_alias", "kind": null,
            "target": "cfg(windows)", "optional": true, "features": [], "source": source
        });
        if let Some(path) = path {
            edge["path"] = path.into();
        }
        owner["dependencies"] = serde_json::json!([edge]);
        let result = Graph::read(&meta).and_then(|graph| graph.validate());
        if result.is_ok() != accepted {
            return Err(format!(
                "wrong dependency identity decision for {path:?} ({source:?}): {result:?}"
            )
            .into());
        }
    }
    Ok(())
}

#[test]
fn declared_boundary_reports_the_shortest_path() -> CheckResult<()> {
    let mut meta = fixture();
    let packages = meta["packages"].as_array_mut().ok_or("packages absent")?;
    for (owner, targets) in [
        (
            "gnunet-service-statistics",
            &["gnunet-config", "gnunet-program-host"][..],
        ),
        ("gnunet-program-host", &["gnunet"][..]),
        ("gnunet-config", &["gnunet-native"][..]),
        ("gnunet-native", &["gnunet"][..]),
    ] {
        let package = packages
            .iter_mut()
            .find(|package| package["name"] == owner)
            .ok_or("boundary fixture package absent")?;
        package["dependencies"] = Value::Array(
            targets
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "name": name, "kind": null, "optional": true, "features": []
                    })
                })
                .collect(),
        );
    }
    let error = fixture_graph(&mut meta)?
        .validate_service_composition()
        .err()
        .ok_or("transitive facade accepted")?;
    if !error
        .to_string()
        .ends_with("gnunet-service-statistics -> gnunet-program-host -> gnunet")
    {
        return Err(format!("expected the shortest dependency path: {error}").into());
    }
    Ok(())
}

#[test]
fn development_fixtures_cannot_promote_test_capabilities_to_production() -> CheckResult<()> {
    for (owner, dependency) in DEVELOPMENT_ONLY
        .iter()
        .flat_map(|&(owner, dependencies)| dependencies.iter().map(move |&name| (owner, name)))
        .chain([("gnunet-transport-service-host", "gnunet-test-fixtures")])
    {
        for kind in [Value::Null, "dev".into(), "build".into()] {
            let mut meta = fixture();
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|package| package["name"] == owner)
                .ok_or("owner absent")?;
            package["dependencies"] = serde_json::json!([{
                "name":dependency,"rename":"fixture_alias","kind":kind,
                "target":"cfg(windows)","optional":true,"features":[]
            }]);
            if validate_dependencies(&mut meta).is_ok() != (kind == "dev") {
                return Err(format!(
                    "incorrect fixture boundary: {owner} -> {dependency} ({kind})"
                )
                .into());
            }
        }
    }
    Ok(())
}
#[test]
fn renamed_optional_target_and_test_dependencies_cannot_hide_ffi_or_layer_edges() -> CheckResult<()>
{
    for (owner, dependency, accepted) in [
        ("gnunet-crypto", "sha2", true),
        ("gnunet-client", "tokio", false),
        ("gnunet-wire", "gnunet", false),
        ("gnunet-cli", "libgnunet", false),
        ("xtask", "gnunet-sys", false),
    ] {
        for kind in [Value::Null, "dev".into(), "build".into()] {
            let mut meta = fixture();
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|p| p["name"] == owner)
                .ok_or("owner absent")?;
            package["dependencies"] = serde_json::json!([{"name":dependency,"rename":"innocent_alias","kind":kind,"target":"cfg(unix)","optional":true,"features":[]}]);
            if validate_dependencies(&mut meta).is_ok() != (accepted && kind != "build") {
                return Err(
                    format!("wrong edge decision for {owner} -> {dependency} ({kind})").into(),
                );
            }
        }
    }
    let mut meta = fixture();
    meta["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .remove(0);
    if validate_dependencies(&mut meta).is_ok() {
        return Err("missing core package accepted".into());
    }
    Ok(())
}
#[test]
fn composition_roots_cannot_be_library_dependencies() -> CheckResult<()> {
    let library = Policy {
        name: "gnunet-example-host",
        directory: "adapters/example-std",
        dependencies: &["gnunet-service-dns", "gnunet-node-sdk", "xtask"],
    };
    for (name, role) in [
        ("gnunet-service-dns", "application"),
        ("gnunet-node-sdk", "platform producer"),
        ("xtask", "development tool"),
    ] {
        let error = validate_layer_edge(&library, policy(name)?)
            .err()
            .ok_or("composition root accepted as a dependency")?;
        if !error
            .to_string()
            .contains(&format!("depends on {role} {name}"))
        {
            return Err(format!("wrong composition rule for {name}: {error}").into());
        }
    }
    validate_layer_edge(&library, policy("gnunet-dns-service-host")?)
}
#[test]
fn portable_libraries_cannot_opt_into_native_hosts_or_the_facade() -> CheckResult<()> {
    let leaf = Policy {
        name: "gnunet-engine",
        directory: "crates/gnunet-engine",
        dependencies: &["gnunet", "gnunet-client-host", "gnunet-types"],
    };
    for dependency in ["gnunet", "gnunet-client-host"] {
        let error = validate_layer_edge(&leaf, policy(dependency)?)
            .err()
            .ok_or("an allowlisted dependency cannot change the portable layer")?;
        if !error.to_string().contains(dependency) {
            return Err(format!("wrong portable rule for {dependency}: {error}").into());
        }
    }
    validate_layer_edge(&leaf, policy("gnunet-types")?)
}

#[test]
fn shared_framing_wire_edge_cannot_hide_a_normal_domain_dependency() -> CheckResult<()> {
    for (kind, accepted) in [
        (Value::Null, false),
        ("dev".into(), true),
        ("build".into(), true),
    ] {
        let mut meta = fixture();
        for (source, target, edge_kind) in [
            ("gnunet-service-runtime", "gnunet-wire", Value::Null),
            ("gnunet-wire", "gnunet-transport", kind),
        ] {
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|p| p["name"] == source)
                .ok_or("package absent")?;
            package["dependencies"] = serde_json::json!([{
                "name":target, "rename":"framing_alias", "kind":edge_kind,
                "target":"cfg(unix)", "optional":true, "features":[]
            }]);
        }
        let result =
            fixture_graph(&mut meta).and_then(|graph| graph.validate_generic_runtime_boundary());
        if result.is_ok() != accepted {
            return Err(format!("wrong framing closure decision: {result:?}").into());
        }
        if let Err(error) = result
            && !error
                .to_string()
                .contains("gnunet-service-runtime -> gnunet-wire -> gnunet-transport")
        {
            return Err(format!("missing original framing dependency path: {error}").into());
        }
    }
    Ok(())
}
#[test]
fn generic_runtime_production_closure_rejects_domain_edges_but_ignores_dev_only() -> CheckResult<()>
{
    for (owner, dependency, kind, rejected_path) in [
        (
            "gnunet-service-runtime",
            "gnunet-statistics",
            Value::Null,
            Some("gnunet-service-runtime -> gnunet-statistics"),
        ),
        (
            "gnunet-native",
            "gnunet-client",
            Value::Null,
            Some("gnunet-service-runtime -> gnunet-config -> gnunet-native -> gnunet-client"),
        ),
        ("gnunet-native", "gnunet-client", "dev".into(), None),
        ("gnunet-native", "gnunet-client", "build".into(), None),
        ("gnunet-service-runtime", "gnunet-hash", Value::Null, None),
        ("gnunet-native", "gnunet-resources", Value::Null, None),
        ("gnunet-native", "gnunet-gnsrecord", Value::Null, None),
        (
            "gnunet-native",
            "gnunet-namecache",
            Value::Null,
            Some("gnunet-service-runtime -> gnunet-config -> gnunet-native -> gnunet-namecache"),
        ),
    ] {
        let mut meta = fixture();
        for (source, target, edge_kind) in [
            ("gnunet-service-runtime", "gnunet-config", Value::Null),
            ("gnunet-config", "gnunet-native", Value::Null),
            (owner, dependency, kind),
        ] {
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|package| package["name"] == source)
                .ok_or("runtime fixture package absent")?;
            package["dependencies"] = serde_json::json!([{
                "name":target,"rename":"innocent_alias","kind":edge_kind,
                "target":"cfg(unix)","optional":true,"features":[]
            }]);
        }
        match (
            fixture_graph(&mut meta).and_then(|graph| graph.validate_generic_runtime_boundary()),
            rejected_path,
        ) {
            (Ok(()), None) => {}
            (Err(error), Some(path)) if error.to_string().contains(path) => {}
            (result, expected) => {
                return Err(format!(
                    "wrong generic runtime closure decision: {result:?}; expected path {expected:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}
#[test]
fn shared_io_closures_reject_business_edges_and_inverted_broker_cycle() -> CheckResult<()> {
    for (root, mid, end, kind, reject) in [
        (
            "gnunet-client-host",
            "gnunet-wire",
            "gnunet-gnsrecord",
            Value::Null,
            false,
        ),
        (
            "gnunet-client-host",
            "gnunet-wire",
            "gnunet-namecache",
            Value::Null,
            true,
        ),
        (
            "gnunet-tcp-communicator-runtime",
            "gnunet-pils-host",
            "gnunet-types",
            Value::Null,
            false,
        ),
        (
            "gnunet-tcp-communicator-runtime",
            "gnunet-transport-ipc-host",
            "gnunet-types",
            Value::Null,
            true,
        ),
        (
            "gnunet-tcp-communicator-runtime",
            "gnunet-pils-host",
            "gnunet-transport-ipc-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-tcp-communicator-runtime",
            "gnunet-core-client-host",
            "gnunet-types",
            Value::Null,
            true,
        ),
        (
            "gnunet-tcp-communicator-runtime",
            "gnunet-udp-communicator-host",
            "gnunet-types",
            Value::Null,
            true,
        ),
        (
            "gnunet-transport-peerstore-runtime",
            "gnunet-core-host",
            "gnunet-types",
            Value::Null,
            true,
        ),
        (
            "gnunet-transport-peerstore-runtime",
            "gnunet-transport-ipc-host",
            "gnunet-types",
            Value::Null,
            false,
        ),
        (
            "gnunet-transport-peerstore-runtime",
            "gnunet-pils-host",
            "gnunet-types",
            Value::Null,
            false,
        ),
        (
            "gnunet-transport-peerstore-runtime",
            "gnunet-transport-ipc-host",
            "gnunet-statistics",
            Value::Null,
            true,
        ),
        (
            "gnunet-nse-host",
            "gnunet-core-host",
            "gnunet-types",
            Value::Null,
            true,
        ),
        (
            "gnunet-nse-host",
            "gnunet-pils-host",
            "gnunet-transport-ipc-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-core-client-host",
            "gnunet-client",
            "gnunet-statistics",
            Value::Null,
            true,
        ),
        (
            "gnunet-core-client-host",
            "gnunet-client",
            "gnunet-statistics",
            "dev".into(),
            false,
        ),
        (
            "gnunet-core-host",
            "gnunet-pils-host",
            "gnunet-statistics",
            Value::Null,
            true,
        ),
        (
            "gnunet-transport-ipc-host",
            "gnunet-transport",
            "gnunet-statistics-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-tcp-communicator-host",
            "gnunet-session-crypto",
            "gnunet-statistics",
            Value::Null,
            true,
        ),
        (
            "gnunet-resolver-broker",
            "gnunet-client-host",
            "gnunet-statistics-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-client-host",
            "gnunet-service-runtime",
            "gnunet-resolver-broker",
            Value::Null,
            true,
        ),
        (
            "gnunet-client-host",
            "gnunet-service-runtime",
            "gnunet-resolver-broker",
            "dev".into(),
            false,
        ),
        (
            "gnunet-client-host",
            "gnunet-service-runtime",
            "gnunet-resolver-broker",
            "build".into(),
            false,
        ),
        (
            "gnunet-udp-communicator-host",
            "gnunet-session-crypto",
            "gnunet-transport-ipc-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-udp-communicator-host",
            "gnunet-session-crypto",
            "gnunet-transport-ipc-host",
            "dev".into(),
            false,
        ),
        (
            "gnunet-udp-communicator-runtime",
            "gnunet-udp-communicator-host",
            "gnunet-transport-application-host",
            Value::Null,
            false,
        ),
        (
            "gnunet-quic-communicator-host",
            "gnunet-pils-host",
            "gnunet-transport-service-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-unix-communicator-host",
            "gnunet-pils-host",
            "gnunet-node-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-quic-communicator-host",
            "gnunet-pils-host",
            "gnunet-unix-communicator-host",
            Value::Null,
            true,
        ),
        (
            "gnunet-udp-communicator-runtime",
            "gnunet-udp-communicator-host",
            "gnunet-quic-communicator-host",
            "dev".into(),
            false,
        ),
    ] {
        let mut meta = fixture();
        for (owner, target, edge_kind) in [(root, mid, Value::Null), (mid, end, kind)] {
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|p| p["name"] == owner)
                .ok_or("fixture owner absent")?;
            package["dependencies"] = serde_json::json!([{"name":target,"rename":"harmless_alias","kind":edge_kind,"target":"cfg(unix)","optional":true,"features":[]}]);
        }
        if fixture_graph(&mut meta)
            .and_then(|graph| graph.validate_shared_io_boundaries())
            .is_err()
            != reject
        {
            return Err(
                format!("wrong shared I/O edge decision for {root} -> {mid} -> {end}").into(),
            );
        }
    }
    let mut missing = fixture();
    missing["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .retain(|p| p["name"] != "gnunet-client-host");
    if fixture_graph(&mut missing)
        .and_then(|graph| graph.validate_shared_io_boundaries())
        .is_ok()
    {
        return Err("missing CLIENT package accepted".into());
    }
    Ok(())
}
#[test]
fn default_and_removed_private_feature_forwarding_are_rejected() -> CheckResult<()> {
    validate_features(&fixture())?;
    for features in [
        serde_json::json!({"default":["std"]}),
        serde_json::json!({"default":[],"legacy-native":[]}),
        serde_json::json!({"default":[],"alias":["dep?/full"]}),
        serde_json::json!({"default":[],"no_std":[]}),
    ] {
        let mut meta = fixture();
        meta["packages"][0]["features"] = features;
        if validate_features(&meta).is_ok() {
            return Err("private/default feature bypass accepted".into());
        }
    }
    if validate_core_source("bad", "// #![no_std]\n#![forbid(unsafe_code)]").is_ok() {
        return Err("commented no_std guard accepted".into());
    }
    Ok(())
}
#[test]
fn optional_native_package_does_not_become_a_private_feature_tier() -> CheckResult<()> {
    let mut meta = fixture();
    meta["packages"][0]["features"] = serde_json::json!({
        "default": [], "runtime": ["dep:gnunet-native", "gnunet-native/std"]
    });
    validate_features(&meta)?;
    meta["packages"][0]["features"]["runtime"] = serde_json::json!(["gnunet-native/legacy-native"]);
    if validate_features(&meta).is_ok() {
        return Err("dependency name allowed a removed feature tier".into());
    }
    Ok(())
}
#[test]
fn binary_command_defaults_do_not_enable_library_default_tiers() -> CheckResult<()> {
    for (targets, defaults, accepted) in [
        (
            serde_json::json!([{"kind":["bin"]},{"kind":["test"]}]),
            serde_json::json!(["statistics"]),
            true,
        ),
        (
            serde_json::json!([{"kind":["lib"]},{"kind":["bin"]}]),
            serde_json::json!(["statistics"]),
            false,
        ),
        (
            serde_json::json!([{"kind":["proc-macro"]}]),
            serde_json::json!(["statistics"]),
            false,
        ),
        (
            serde_json::json!([{"kind":["bin"]}]),
            serde_json::json!(["dep:network"]),
            false,
        ),
        (
            serde_json::json!([{"kind":["bin"]}]),
            serde_json::json!(["default"]),
            false,
        ),
    ] {
        let mut meta = fixture();
        meta["packages"][0]["targets"] = targets;
        meta["packages"][0]["features"] =
            serde_json::json!({"default": defaults, "statistics": ["dep:network"]});
        if validate_features(&meta).is_ok() != accepted {
            return Err("binary command defaults changed the library feature boundary".into());
        }
    }
    Ok(())
}
#[test]
fn private_command_library_defaults_stay_inside_the_application() -> CheckResult<()> {
    let mut meta = fixture();
    let app = meta["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .iter_mut()
        .find(|package| package["name"] == "gnunet-cli")
        .ok_or("command package absent")?;
    app["features"] = serde_json::json!({"default":["statistics"],"statistics":[]});
    app["publish"] = serde_json::json!([]);
    app["targets"] = serde_json::json!([
        {"kind":["bin"]},
        {"kind":["lib"],"crate_types":["lib"]}
    ]);
    validate_features(&meta)?;
    let app = meta["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .iter_mut()
        .find(|package| package["name"] == "gnunet-cli")
        .ok_or("command package absent")?;
    app["publish"] = Value::Null;
    if validate_features(&meta).is_ok() {
        return Err("a publishable library inherited application defaults".into());
    }
    Ok(())
}
#[test]
fn facade_defaults_select_only_the_portable_api() -> CheckResult<()> {
    let mut meta = fixture();
    validate_features(&meta)?;
    for features in [
        serde_json::json!({"default":[], "portable":[]}),
        serde_json::json!({"default":["portable", "std"], "portable":[], "std":[]}),
        serde_json::json!({"default":["portable"]}),
        serde_json::json!({"portable":[]}),
    ] {
        facade_fixture(&mut meta)?["features"] = features;
        if validate_features(&meta).is_ok() {
            return Err("facade accepted defaults other than its portable API".into());
        }
    }
    Ok(())
}

fn facade_fixture(meta: &mut Value) -> CheckResult<&mut Value> {
    meta["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .iter_mut()
        .find(|package| package["name"] == "gnunet")
        .ok_or_else(|| "facade absent".into())
}

#[test]
fn new_facade_client_features_require_an_isolation_profile() -> CheckResult<()> {
    let facade = serde_json::json!({"features": {"official-example-client":["std"]}});
    let error = validate_declarations(&facade)
        .err()
        .ok_or("unclassified facade client accepted")?;
    if !error
        .to_string()
        .contains("without an isolation profile: official-example-client")
    {
        return Err(format!("wrong missing profile diagnostic: {error}").into());
    }
    Ok(())
}

#[test]
fn native_pils_client_selects_only_the_host_ipc_api() -> CheckResult<()> {
    const PROFILE: &str = "official-pils-client";
    let facade = serde_json::json!({
        "features": {
            "std": [],
            "pils": ["dep:gnunet-pils"],
            "official-client": ["std", "dep:gnunet-client-host"],
            "official-pils-client": ["dep:gnunet-pils-host", "official-client", "gnunet-pils-host/client"],
            "official-pils-local-key": ["official-pils-client", "gnunet-pils-host/local-key"]
        },
        "dependencies": [
            {"name":"gnunet-pils-host","rename":null},
            {"name":"gnunet-client-host","rename":null}
        ]
    });
    validate_profile(&facade, PROFILE)?;
    validate_profile(&facade, "official-pils-local-key")?;
    for additions in [
        &["gnunet-pils-host/service"][..],
        &[],
        &["gnunet-pils-host/client", "pils"],
    ] {
        let mut invalid = facade.clone();
        let selection: Vec<_> = ["dep:gnunet-pils-host", "official-client"]
            .into_iter()
            .chain(additions.iter().copied())
            .collect();
        invalid["features"][PROFILE] = serde_json::json!(selection);
        if validate_profile(&invalid, PROFILE).is_ok() {
            return Err(format!("{PROFILE} accepted {selection:?}").into());
        }
    }
    Ok(())
}

#[test]
fn independent_client_features_reject_direct_and_transitive_native_alias_leaks() -> CheckResult<()>
{
    for (feature, host, portable) in [
        ("official-dht-client", "gnunet-dht-client-host", &[][..]),
        (
            "official-gns-client",
            "gnunet-gns-client-host",
            &["gns-client"][..],
        ),
    ] {
        let host_activation = format!("dep:{host}");
        let direct: Vec<_> = ["std", host_activation.as_str()]
            .into_iter()
            .chain(portable.iter().copied())
            .collect();
        let facade = serde_json::json!({
            "features": {
                "alloc": [],
                "std": ["alloc"],
                "gns-client": ["gnunet-client/gns"],
                feature: direct
            },
            "dependencies": [
                {"name":host,"optional":true,"rename":null},
                {"name":"gnunet-resolver-broker","optional":true,"rename":"innocent_alias"}
            ]
        });
        validate_profile(&facade, feature)?;
        for (name, bad) in [
            (
                feature,
                serde_json::json!(["std", "official-client", format!("dep:{host}")]),
            ),
            (feature, serde_json::json!(["std"])),
            ("std", serde_json::json!(["alloc", "dep:innocent_alias"])),
            ("alloc", serde_json::json!(["innocent_alias/runtime"])),
        ] {
            let mut invalid = facade.clone();
            invalid["features"][name] = bad;
            if validate_profile(&invalid, feature).is_ok() {
                return Err(format!("accepted invalid {feature} activation via {name}").into());
            }
        }
    }
    Ok(())
}
#[test]
fn facade_host_adapters_must_remain_optional_normal_dependencies() -> CheckResult<()> {
    for dependency in [
        "gnunet-resolver-broker",
        "gnunet-arm-client-host",
        "gnunet-arm-service-host",
        "gnunet-service-runtime",
        "gnunet-statistics-host",
        "gnunet-config",
        "gnunet-statistics-store",
        "gnunet-dnsstub-host",
    ] {
        for (optional, kind, accepted) in [
            (true, Value::Null, true),
            (false, Value::Null, false),
            (true, "build".into(), false),
            (true, "dev".into(), false),
        ] {
            let mut metadata = fixture();
            let core = metadata["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|package| package["name"] == "gnunet")
                .ok_or("facade absent")?;
            core["dependencies"] = serde_json::json!([{"name":dependency,"kind":kind,"optional":optional,"features":[]}]);
            if validate_dependencies(&mut metadata).is_ok() != accepted {
                return Err(format!("facade host boundary failed for {dependency}").into());
            }
        }
    }
    Ok(())
}
fn fs_extraction_fixture(feature: &str) -> Value {
    let packages: Vec<_> = [
        (
            "fixture",
            "gnunet-fs-extraction-check",
            "tests/features/fs-extraction",
        ),
        ("fs", "gnunet-fs-host", "adapters/fs-std"),
        (
            "extractor",
            "gnunet-extractor-host",
            "adapters/extractor-std",
        ),
        ("facade", "gnunet", "crates/gnunet"),
        ("helper", "offline-helper", "crates/offline-helper"),
        ("target", "gnunet-client-host", "crates/renamed-dependency"),
    ]
    .into_iter()
    .map(|(id, name, directory)| {
        serde_json::json!({
            "id":id,"name":name,"manifest_path":format!("/workspace/{directory}/Cargo.toml"),
            "targets":[{"kind":["lib"]}]
        })
    })
    .collect();
    let root_dependency = if feature == "facade" { "facade" } else { "fs" };
    serde_json::json!({
        "packages":packages,
        "resolve":{"root":"fixture","nodes":[
            {"id":"fixture","features":[feature],"deps":[{"name":"selected_sdk","pkg":root_dependency,"dep_kinds":[{"kind":null}]}]},
            {"id":"fs","features":["extraction"],"deps":[{"name":"extractor","pkg":"extractor","dep_kinds":[{"kind":null}]}]},
            {"id":"extractor","features":[],"deps":[]},
            {"id":"facade","features":["official-fs-extraction"],"deps":[{"name":"fs","pkg":"fs","dep_kinds":[{"kind":null}]}]},
            {"id":"helper","features":[],"deps":[{"name":"innocent_alias","pkg":"target","dep_kinds":[{"kind":null}]}]},
            {"id":"target","features":[],"deps":[]}
        ]}
    })
}

#[test]
fn fs_extraction_allows_native_files_without_allowing_a_runtime_edge() -> CheckResult<()> {
    let mut meta = fs_extraction_fixture("host");
    let helper = meta["packages"]
        .as_array_mut()
        .ok_or("packages absent")?
        .iter_mut()
        .find(|package| package["id"] == "helper")
        .ok_or("helper absent")?;
    helper["name"] = "gnunet-native".into();
    helper["manifest_path"] = "/workspace/adapters/native-std/Cargo.toml".into();
    let nodes = meta["resolve"]["nodes"]
        .as_array_mut()
        .ok_or("nodes absent")?;
    let fs = nodes
        .iter_mut()
        .find(|node| node["id"] == "fs")
        .ok_or("FS absent")?;
    fs["deps"]
        .as_array_mut()
        .ok_or("dependencies absent")?
        .push(serde_json::json!({"name":"native","pkg":"helper","dep_kinds":[{"kind":null}]}));
    let helper = nodes
        .iter_mut()
        .find(|node| node["id"] == "helper")
        .ok_or("helper node absent")?;
    let runtime = helper["deps"].take();
    helper["deps"] = serde_json::json!([]);
    validate_fs_extraction_graph(&meta, "host")?;
    let nodes = meta["resolve"]["nodes"]
        .as_array_mut()
        .ok_or("nodes absent")?;
    nodes
        .iter_mut()
        .find(|node| node["id"] == "helper")
        .ok_or("helper node absent")?["deps"] = runtime;
    if validate_fs_extraction_graph(&meta, "host").is_ok() {
        return Err("native file dependency concealed a runtime edge".into());
    }
    Ok(())
}
#[test]
fn fs_extraction_resolved_graph_rejects_renamed_transitive_runtime_leaks() -> CheckResult<()> {
    for feature in ["host", "facade"] {
        for forbidden in [
            "gnunet-client-host",
            "gnunet-datastore-host",
            "gnunet-service-runtime",
            "tokio",
        ] {
            let mut meta = fs_extraction_fixture(feature);
            validate_fs_extraction_graph(&meta, feature)?;
            let package = meta["packages"]
                .as_array_mut()
                .ok_or("packages absent")?
                .iter_mut()
                .find(|package| package["id"] == "target")
                .ok_or("renamed package absent")?;
            package["name"] = forbidden.into();
            let fs = meta["resolve"]["nodes"]
                .as_array_mut()
                .ok_or("nodes absent")?
                .iter_mut()
                .find(|node| node["id"] == "fs")
                .ok_or("FS node absent")?;
            fs["deps"].as_array_mut().ok_or("dependencies absent")?.push(
                serde_json::json!({"name":"ordinary_metadata","pkg":"helper","dep_kinds":[{"kind":null}]})
            );
            match validate_fs_extraction_graph(&meta, feature) {
                Err(error)
                    if error
                        .to_string()
                        .contains(&format!("gnunet-fs-host -> offline-helper -> {forbidden}")) => {}
                result => {
                    return Err(format!(
                        "wrong offline extraction dependency decision: {result:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn fs_extraction_resolved_graph_ignores_dev_build_and_host_macro_closures() -> CheckResult<()> {
    for feature in ["host", "facade"] {
        for (kind, proc_macro) in [
            ("dev".into(), false),
            ("build".into(), false),
            (Value::Null, true),
        ] {
            let mut meta = fs_extraction_fixture(feature);
            let fs = meta["resolve"]["nodes"]
                .as_array_mut()
                .ok_or("nodes absent")?
                .iter_mut()
                .find(|node| node["id"] == "fs")
                .ok_or("FS node absent")?;
            fs["deps"].as_array_mut().ok_or("dependencies absent")?.push(
                serde_json::json!({"name":"host_only","pkg":"helper","dep_kinds":[{"kind":kind}]})
            );
            if proc_macro {
                let helper = meta["packages"]
                    .as_array_mut()
                    .ok_or("packages absent")?
                    .iter_mut()
                    .find(|package| package["id"] == "helper")
                    .ok_or("host macro package absent")?;
                helper["targets"] = serde_json::json!([{"kind":["proc-macro"]}]);
            }
            validate_fs_extraction_graph(&meta, feature)?;
        }
    }
    let mut empty = fs_extraction_fixture("host");
    empty["resolve"]["nodes"][0]["deps"] = serde_json::json!([]);
    if validate_fs_extraction_graph(&empty, "host").is_ok() {
        return Err("empty offline extraction fixture accepted".into());
    }
    Ok(())
}

#[test]
fn noalloc_graph_excludes_host_macros_but_rejects_target_std_or_missing_core() -> CheckResult<()> {
    let names: Vec<_> = ["fixture"]
        .into_iter()
        .chain(REQUIRED_NOALLOC_CORE.iter().copied())
        .chain(["miniz_oxide", "adler2", "host-macro"])
        .collect();
    let mut packages = Vec::new();
    let mut nodes = Vec::new();
    for &name in &names {
        packages.push(serde_json::json!({"id":name,"name":name,"manifest_path":format!("/workspace/crates/{name}/Cargo.toml"),"targets":[{"kind":[if name=="host-macro" {"proc-macro"}else{"lib"}]}]}));
        let deps: Vec<_> = if name == "fixture" {
            names[1..]
                .iter()
                .map(|dep| serde_json::json!({"pkg":dep,"dep_kinds":[{"kind":null}]}))
                .collect()
        } else {
            Vec::new()
        };
        nodes.push(serde_json::json!({"id":name,"features":if name=="host-macro" {vec!["std"]}else{vec![]},"deps":deps}));
    }
    let meta = serde_json::json!({"packages":packages,"resolve":{"root":"fixture","nodes":nodes}});
    validate_noalloc_graph(&meta)?;
    let mut target_std = meta.clone();
    let types = target_std["resolve"]["nodes"]
        .as_array_mut()
        .ok_or("nodes absent")?
        .iter_mut()
        .find(|node| node["id"] == "gnunet-types")
        .ok_or("types absent")?;
    types["features"] = serde_json::json!(["std"]);
    if validate_noalloc_graph(&target_std).is_ok() {
        return Err("target std accepted".into());
    }
    let mut compressor_alloc = meta.clone();
    let miniz = compressor_alloc["resolve"]["nodes"]
        .as_array_mut()
        .ok_or("nodes absent")?
        .iter_mut()
        .find(|node| node["id"] == "miniz_oxide")
        .ok_or("miniz absent")?;
    miniz["features"] = serde_json::json!(["with-alloc"]);
    if validate_noalloc_graph(&compressor_alloc).is_ok() {
        return Err("miniz hidden compressor allocation accepted".into());
    }
    let mut omitted = meta;
    let udp = "gnunet-udp-communicator-core";
    omitted["resolve"]["nodes"][0]["deps"]
        .as_array_mut()
        .ok_or("fixture dependencies absent")?
        .retain(|edge| edge["pkg"] != udp);
    let error = validate_noalloc_graph(&omitted)
        .err()
        .ok_or("fixture without UDP core accepted")?;
    if !error.to_string().contains(udp) {
        return Err(format!("fixture failed through the wrong boundary: {error}").into());
    }
    Ok(())
}
