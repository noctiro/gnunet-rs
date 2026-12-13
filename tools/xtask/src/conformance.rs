//! Validate the source index and the official C API catalog.
use serde_json::Value;
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    fs,
    io::{self, Write},
    path::{Component, Path},
    process::Command,
};

type CheckResult<T> = Result<T, Box<dyn Error>>;

struct ApiInventory {
    ready: bool,
    reference_checked: bool,
    build_checked: bool,
}
const SUBSYSTEMS: &[&str] = &[
    "util",
    "statistics",
    "testbed",
    "arm",
    "peerstore",
    "nat",
    "nat-auto",
    "pils",
    "transport",
    "core",
    "nse",
    "hostlist",
    "topology",
    "dns",
    "identity",
    "namecache",
    "namestore",
    "datacache",
    "datastore",
    "dht",
    "cadet",
    "seti",
    "setu",
    "regex",
    "revocation",
    "vpn",
    "gns",
    "zonemaster",
    "fs",
    "exit",
    "pt",
    "reclaim",
    "messenger",
    "rest",
];
const FOUNDATIONS: &[&str] = &[
    "wire",
    "crypto",
    "hello",
    "block",
    "gnsrecord",
    "service-runtime",
    "storage-contracts",
    "reference-harness",
];
/// Validate the compiler-derived public API/operation catalog and its provenance.
/// Strict mode requires a complete catalog and a checked C source and build.
pub(crate) fn check_api_inventory(strict: bool) -> CheckResult<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root absent")?;
    let before = crate::inputs::fingerprint()?;
    let inventory = load_api_inventory(root)?;
    if crate::inputs::fingerprint()? != before {
        return Err(
            "implementation or specification changed during API inventory validation".into(),
        );
    }
    if strict {
        require_api_complete(&inventory)?;
    }
    Ok(())
}

fn load_api_inventory(root: &Path) -> CheckResult<ApiInventory> {
    // Execute the fixed repository checker, never commands supplied by catalog data.
    let mut command = Command::new("python3");
    command
        .current_dir(root)
        .args(["-B", "tools/api_inventory/check.py", "--json"]);
    if let Some(source) = env::var_os("GNUNET_REFERENCE_SOURCE") {
        command.arg("--source").arg(source);
    }
    if let Some(build) = env::var_os("GNUNET_API_REFERENCE_BUILD") {
        command.arg("--build").arg(build);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(format!(
            "official API inventory invalid: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    if output.stdout.len() > 8 * 1024 * 1024 {
        return Err("API inventory checker output exceeds 8 MiB".into());
    }
    let mut document: Value = serde_json::from_slice(&output.stdout)?;
    let inventory = parse_api_inventory(&document)?;
    if let Some(object) = document.as_object_mut() {
        object.remove("required_criteria");
    }
    writeln!(io::stdout().lock(), "official API inventory: {document}")?;
    Ok(inventory)
}

fn parse_api_inventory(document: &Value) -> CheckResult<ApiInventory> {
    if !["valid", "valid-incomplete"].contains(&text(document, "status")?)
        || document["full_gnunet_conformance_claim"] != false
        || document["evidence_validation_required_externally"] != true
    {
        return Err(
            "API catalog cannot substitute its status for official conformance evidence".into(),
        );
    }
    let rows = document["required_criteria"]
        .as_object()
        .ok_or("API inventory criteria absent")?;
    let expected: BTreeSet<_> = SUBSYSTEMS.iter().chain(FOUNDATIONS).copied().collect();
    if rows.keys().map(String::as_str).collect::<BTreeSet<_>>() != expected {
        return Err("API criteria must cover every required subsystem and foundation".into());
    }
    for (owner, values) in rows {
        let values = values
            .as_array()
            .ok_or("API owner criteria must be an array")?;
        let mut unique = BTreeSet::new();
        for value in values {
            let id = value
                .as_str()
                .filter(|id| !id.is_empty() && !id.contains('\0'))
                .ok_or("invalid API criterion ID")?;
            if !unique.insert(id) {
                return Err("duplicate API criterion ID for owner".into());
            }
        }
        // These owners have no dedicated public API declarations in the pinned
        // catalog. Their service behavior remains in the release requirements
        // and the catalog's operation review.
        if unique.is_empty()
            && ![
                "exit",
                "hostlist",
                "pt",
                "reference-harness",
                "topology",
                "zonemaster",
            ]
            .contains(&owner.as_str())
        {
            return Err(format!("API/operation obligations cannot disappear for {owner}").into());
        }
    }
    let boolean = |name: &str| {
        document[name]
            .as_bool()
            .ok_or_else(|| format!("API inventory boolean absent: {name}"))
    };
    let ready = boolean("inventory_ready")?;
    if ready != (document["status"] == "valid") {
        return Err("API readiness/status mismatch".into());
    }
    Ok(ApiInventory {
        ready,
        reference_checked: boolean("source_verified")?,
        build_checked: boolean("build_profile_verified")?,
    })
}

fn require_api_complete(inventory: &ApiInventory) -> CheckResult<()> {
    if !inventory.ready || !inventory.reference_checked || !inventory.build_checked {
        return Err("official API/operation inventory incomplete or unvalidated profile; strict checks require all catalog obligations and pinned GNUNET_REFERENCE_SOURCE plus GNUNET_API_REFERENCE_BUILD".into());
    }
    Ok(())
}

fn text<'a>(value: &'a Value, field: &str) -> CheckResult<&'a str> {
    value[field]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing/nonempty string required: {field}").into())
}

fn array<'a>(value: &'a Value, field: &str) -> CheckResult<&'a [Value]> {
    value[field]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("array required: {field}").into())
}

fn relative(path: &str) -> CheckResult<&Path> {
    let path = Path::new(path);
    if path.as_os_str().is_empty()
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err("path must be a nonempty repository-relative path without traversal".into());
    }
    Ok(path)
}

fn check_file(root: &Path, path: &str) -> CheckResult<()> {
    let actual = root.join(relative(path)?).canonicalize()?;
    if !actual.starts_with(root) {
        return Err("file escapes the repository".into());
    }
    let metadata = fs::metadata(actual)?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("expected a nonempty file".into());
    }
    Ok(())
}

/// Check that each owner links to nonempty files in the checkout.
pub(crate) fn check_implementation_paths(root: &Path) -> CheckResult<()> {
    let root = root.canonicalize()?;
    let ledger: Value =
        serde_json::from_slice(&fs::read(root.join("spec/gnunet/conformance.json"))?)?;
    let mut errors = Vec::new();
    for (field, owners) in [
        ("foundations", FOUNDATIONS),
        ("required_subsystems", SUBSYSTEMS),
    ] {
        for entry in required_owners(&ledger, field, owners)? {
            implementation_paths(&root, entry, &mut errors)?;
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n").into())
    }
}

fn required_owners<'a>(
    index: &'a Value,
    field: &str,
    expected: &[&str],
) -> CheckResult<&'a [Value]> {
    let rows = array(index, field)?;
    if rows.len() != expected.len() {
        return Err(format!("{field} must list all {} required owners", expected.len()).into());
    }
    for (entry, owner) in rows.iter().zip(expected) {
        let id = text(entry, "id")?;
        if id != *owner || entry["required"] != true {
            return Err(format!("{field}: expected required owner {owner}, found {id}").into());
        }
    }
    Ok(rows)
}

fn implementation_paths(root: &Path, entry: &Value, errors: &mut Vec<String>) -> CheckResult<()> {
    let id = text(entry, "id")?;
    let mut paths = BTreeSet::new();
    for file in array(entry, "implementation_files")? {
        let path = file
            .as_str()
            .ok_or("implementation path must be a string")?;
        if !paths.insert(path) {
            errors.push(format!("duplicate implementation path for {id}: {path}"));
        } else if let Err(error) = check_file(root, path) {
            errors.push(format!("{id}: {path}: {error}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_index_reports_all_invalid_paths_in_order() -> CheckResult<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).canonicalize()?;
        let entry = serde_json::json!({
            "id": "wire",
            "implementation_files": ["Cargo.toml", "missing.rs", "gone.rs", "../bad", "Cargo.toml"]
        });
        let mut errors = Vec::new();
        implementation_paths(&root, &entry, &mut errors)?;
        assert_eq!(errors.len(), 4);
        assert!(errors[0].contains("wire: missing.rs"));
        assert!(errors[1].contains("wire: gone.rs"));
        assert!(errors[2].contains("traversal"));
        assert!(errors[3].contains("duplicate"));
        Ok(())
    }

    #[test]
    fn source_index_rejects_missing_replaced_or_optional_owners() -> CheckResult<()> {
        let row = serde_json::json!({"id": "wire", "required": true});
        let field = "foundations";
        required_owners(&serde_json::json!({"foundations": [row]}), field, &["wire"])?;
        for invalid in [
            serde_json::json!({"foundations": []}),
            serde_json::json!({"foundations": [{"id": "block", "required": true}]}),
            serde_json::json!({"foundations": [{"id": "wire", "required": false}]}),
        ] {
            if required_owners(&invalid, field, &["wire"]).is_ok() {
                return Err("invalid source index owner was accepted".into());
            }
        }
        Ok(())
    }
    fn api_fixture() -> Value {
        let criteria: serde_json::Map<_, _> = SUBSYSTEMS
            .iter()
            .chain(FOUNDATIONS)
            .map(|owner| {
                (
                    (*owner).to_owned(),
                    serde_json::json!([format!("api.{owner}.required")]),
                )
            })
            .collect();
        serde_json::json!({"status":"valid-incomplete","inventory_ready":false,
            "full_gnunet_conformance_claim":false,"evidence_validation_required_externally":true,
            "source_verified":false,"build_profile_verified":false,"required_criteria":criteria})
    }

    #[test]
    fn api_inventory_requires_all_owners_unique_obligations_and_explicit_readiness()
    -> CheckResult<()> {
        let document = api_fixture();
        if require_api_complete(&parse_api_inventory(&document)?).is_ok() {
            return Err("pending API inventory gained completeness credit".into());
        }
        for malformed in [
            {
                let mut d = document.clone();
                d["required_criteria"]
                    .as_object_mut()
                    .ok_or("criteria absent")?
                    .remove("crypto");
                d
            },
            {
                let mut d = document.clone();
                d["required_criteria"]["wire"] = serde_json::json!([]);
                d
            },
            {
                let mut d = document.clone();
                d["required_criteria"]["wire"] =
                    serde_json::json!(["api.required", "api.required"]);
                d
            },
            {
                let mut d = document.clone();
                d["inventory_ready"] = true.into();
                d
            },
            {
                let mut d = document.clone();
                d["full_gnunet_conformance_claim"] = true.into();
                d
            },
        ] {
            if parse_api_inventory(&malformed).is_ok() {
                return Err("malformed API inventory passed".into());
            }
        }
        let mut reviewed = document;
        reviewed["status"] = "valid".into();
        reviewed["inventory_ready"] = true.into();
        if require_api_complete(&parse_api_inventory(&reviewed)?).is_ok() {
            return Err("API profile without C source/build provenance passed".into());
        }
        reviewed["source_verified"] = true.into();
        reviewed["build_profile_verified"] = true.into();
        require_api_complete(&parse_api_inventory(&reviewed)?)?;
        Ok(())
    }
}
