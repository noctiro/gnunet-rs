//! Manifest requests on dormant, renamed dependencies must obey the normal edge contract.

use super::{CheckResult, Value, fixture, fixture_graph};
use serde_json::json;

const CONSUMER: &str = "gnunet-regex-server-host";
const PROVIDER: &str = "gnunet-dht-client-host";

fn check(edge: Value, consumer_features: Value, provider_features: Value) -> CheckResult<()> {
    check_for(CONSUMER, edge, consumer_features, provider_features)
}

fn check_for(
    consumer: &str,
    edge: Value,
    consumer_features: Value,
    provider_features: Value,
) -> CheckResult<()> {
    let mut meta = fixture();
    let provider = edge["name"].as_str().ok_or("dependency name absent")?;
    for package in meta["packages"].as_array_mut().ok_or("packages absent")? {
        if package["name"] == consumer {
            package["dependencies"] = json!([edge]);
            package["features"] = consumer_features.clone();
        } else if package["name"] == provider {
            package["features"] = provider_features.clone();
        }
    }
    fixture_graph(&mut meta)?.validate_feature_contracts()
}

#[test]
fn inactive_get_identity_edge_cannot_request_the_pils_service() -> CheckResult<()> {
    let mut identity = edge();
    identity["name"] = json!("gnunet-pils-host");
    identity["rename"] = json!("identity");
    identity["target"] = json!("cfg(target_os = \"none\")");
    let forwarding = json!({"extra": ["identity?/service"]});
    let provider = json!({"service":[]});
    rejects(
        check_for("gnunet-dht-get", identity.clone(), forwarding, provider.clone()),
        "gnunet-dht-get/extra -> gnunet-pils-host: no resolved feature contract permits [service] on cfg(target_os = \"none\")".into(),
    )?;
    identity["features"] = json!(["service"]);
    check_for("gnunet-service-pils", identity, json!({}), provider)
}

#[test]
fn pils_consumers_cannot_acquire_local_authority_via_a_dormant_alias() -> CheckResult<()> {
    for (owner, provider, allowed, extra) in [
        ("gnunet-nse-host", "gnunet-pils", "alloc", "active-identity"),
        (
            "gnunet-nse-host",
            "gnunet-pils-host",
            "client",
            "identity-store",
        ),
        (
            "gnunet-scrypt-command",
            "gnunet-pils-host",
            "identity-store",
            "initial-signer",
        ),
    ] {
        let mut dependency = edge();
        dependency["name"] = json!(provider);
        dependency["features"] = json!([allowed]);
        let features = json!({allowed: [], extra: []});
        check_for(owner, dependency.clone(), json!({}), features.clone())?;
        let mut combined = [allowed, extra];
        combined.sort();
        rejects(
            check_for(
                owner,
                dependency,
                json!({"unexpected":[format!("lookup?/{extra}")]}),
                features,
            ),
            format!(
                "{owner}/unexpected -> {provider}: no resolved feature contract permits [{}] on cfg(windows)",
                combined.join(", ")
            ),
        )?;
    }
    Ok(())
}

fn edge() -> Value {
    json!({
        "name": PROVIDER, "rename": "lookup", "kind": null, "optional": true,
        "target": "cfg(windows)", "uses_default_features": false, "features": []
    })
}

fn rejects(result: CheckResult<()>, expected: String) -> CheckResult<()> {
    match result {
        Err(error) if error.to_string() == expected => Ok(()),
        result => Err(format!("expected {expected:?}, got {result:?}").into()),
    }
}

#[test]
fn optional_target_requests_follow_aliases_and_local_features() -> CheckResult<()> {
    let provider = json!({"hello-offer":[]});
    for selection in ["lookup/hello-offer", "lookup?/hello-offer"] {
        let forwarding = json!({"public":["transport"], "transport":[selection]});
        rejects(
            check(edge(), forwarding, provider.clone()),
            format!(
                "{CONSUMER}/public -> {PROVIDER}: no resolved feature contract permits [hello-offer] on cfg(windows)"
            ),
        )?;
    }
    for kind in ["dev", "build"] {
        let mut non_normal = edge();
        non_normal["kind"] = json!(kind);
        non_normal["optional"] = json!(false);
        check(
            non_normal,
            json!({"public":["lookup/hello-offer"]}),
            provider.clone(),
        )?;
    }
    check(edge(), json!({"public":["dep:lookup"]}), provider.clone())?;
    let mut fixed = edge();
    fixed["features"] = json!(["hello-offer"]);
    rejects(
        check(fixed, json!({}), provider),
        format!(
            "{CONSUMER} -> {PROVIDER}: no resolved feature contract permits the declared features [hello-offer] on cfg(windows)"
        ),
    )
}

#[test]
fn implicit_defaults_require_a_provider_default_and_an_enabled_edge() -> CheckResult<()> {
    for enabled in [true, false] {
        for defined in [true, false] {
            let mut edge = edge();
            edge["uses_default_features"] = json!(enabled);
            let provider = if defined {
                json!({"default":[]})
            } else {
                json!({})
            };
            let result = check(edge, json!({"public":["dep:lookup"]}), provider);
            if enabled && defined {
                rejects(
                    result,
                    format!(
                        "{CONSUMER} -> {PROVIDER}: no resolved feature contract permits the declared features [default] on cfg(windows)"
                    ),
                )?;
            } else {
                result?;
            }
        }
    }
    Ok(())
}
