use super::*;
use crate::node_stage::{prefix, publication::Output};
use crate::profiles::node::{IMAGE_NAT_HELPERS, image_node};
use serde_json::json;
use std::{
    env,
    io::Cursor,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn image_plan_requires_both_nat_helper_packages_when_selected() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = |directory: &str, name: &str| {
        json!({
            "id": name,
            "name": name,
            "manifest_path": root.join(directory).join("Cargo.toml"),
            "targets": [{"name": name, "kind": ["bin"]}],
        })
    };
    let node = package("apps/gnunet-node", "gnunet-node");
    let [client, server] =
        IMAGE_NAT_HELPERS.map(|(directory, selection)| package(directory, selection.package));
    for incomplete in [
        json!({"workspace_root": root, "packages": [&node, &client]}),
        json!({"workspace_root": root, "packages": [&node, &server]}),
    ] {
        if Plan::from_metadata(&incomplete, image_selections(NatHelpers::Include)).is_ok() {
            return Err("image plan accepted one missing NAT helper".into());
        }
    }
    let all = json!({"workspace_root": root, "packages": [node, client, server]});
    for helpers in [NatHelpers::Omit, NatHelpers::Include] {
        let plan = Plan::from_metadata(&all, image_selections(helpers))?;
        let mut expected = vec![image_node(helpers)];
        if helpers.included() {
            expected.extend(IMAGE_NAT_HELPERS.map(|(_, selection)| selection));
        }
        if plan.selections() != expected {
            return Err("node build and installed helper programs differ".into());
        }
    }
    Ok(())
}

#[test]
fn stage_uses_the_original_cargo_target_and_a_fresh_prefix() -> Result<()> {
    let directory = directory()?;
    let binary = directory.0.join("gnunet-arm.exe");
    fs::write(&binary, b"fixture artifact")?;
    let target = Target::from_cfg("x86_64-pc-windows-msvc".into(), "target_os=\"windows\"")?;
    let unit = Unit {
        id: "workspace-arm".into(),
        name: "gnunet-arm-cli".into(),
        features: Features::Default,
        targets: BTreeMap::from([("gnunet-arm", Location::Bin)]),
    };
    let message = |package_id: &str, test: bool| {
        json!({
            "reason": "compiler-artifact", "package_id": package_id,
            "executable": binary, "target": {"name": "gnunet-arm", "kind": ["bin"]},
            "profile": {"test": test},
        })
    };
    let finished = json!({"reason": "build-finished", "success": true});
    let wrong = format!(
        "{}\n{}\n{finished}\n",
        message("foreign-arm", false),
        message("workspace-arm", true)
    );
    if unit
        .collect(Cursor::new(wrong.as_bytes()), target.executable_suffix())
        .is_ok()
    {
        return Err("foreign binary or test executable completed a release plan".into());
    }
    let messages = format!("{}\n{finished}\n", message("workspace-arm", false));
    let artifacts = unit.collect(Cursor::new(messages.as_bytes()), target.executable_suffix())?;
    fs::rename(&binary, directory.0.join("retired artifact.exe"))?;
    fs::write(&binary, b"replacement artifact")?;
    let output = directory.0.join("installed prefix");
    let stage = Output::resolve(&output)?.begin()?;
    prefix::stage(
        stage.path(),
        &target,
        artifacts,
        prefix::Data::load(&super::super::bootstrap::Selection::Disabled, None)?,
        &super::super::service::Assets::new(target.platform(), None)?,
    )?;
    stage.publish()?;
    if fs::read(output.join("bin/gnunet-arm.exe"))? != b"fixture artifact"
        || !output.join("share/gnunet/config.d/00-paths.conf").is_file()
        || !output.join("share/gnunet/node.conf").is_file()
        || Output::resolve(&output).is_ok()
    {
        return Err(
            "stage lost an artifact, default configuration or exclusive destination".into(),
        );
    }
    Ok(())
}

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

fn directory() -> Result<Directory> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = env::temp_dir().join(format!("gnunet-stage-{}-{nonce:x}", std::process::id()));
    fs::create_dir(&path)?;
    Ok(Directory(path.canonicalize()?))
}

#[test]
fn desktop_dispatcher_and_standalone_commands_ship_their_declared_groups() -> Result<()> {
    use crate::profiles::cli;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut metadata = package_metadata(&cargo, &root)?;
    let target = Target::from_cfg(
        "x86_64-unknown-linux-gnu".into(),
        "target_os=\"linux\"\ntarget_env=\"gnu\"",
    )?;
    let plan = Plan::desktop(&metadata, &target)?;
    let units: Vec<_> = plan
        .units
        .iter()
        .filter(|unit| unit.name == cli::PACKAGE)
        .collect();
    for (name, features) in [
        (cli::PACKAGE, Features::Default),
        ("gnunet-statistics", Features::Only("statistics")),
        ("gnunet-search", Features::Only("fs")),
    ] {
        let unit = units
            .iter()
            .find(|unit| unit.targets.contains_key(name))
            .ok_or(name)?;
        if unit.features != features {
            return Err(format!("{name}: expected {features}, got {}", unit.features).into());
        }
        if features == Features::Default && unit.targets.len() != 1 {
            return Err("dispatcher must be the only CLI using default features".into());
        }
    }

    // CADET has no standalone target whose build could reveal a missing group.
    let defaults = metadata["packages"]
        .as_array_mut()
        .and_then(|packages| {
            packages
                .iter_mut()
                .find(|package| package["name"] == cli::PACKAGE)
        })
        .and_then(|cli| cli["features"]["default"].as_array_mut())
        .ok_or("missing CLI defaults")?;
    defaults.retain(|group| group != "cadet");
    let error = Plan::desktop(&metadata, &target)
        .err()
        .ok_or("staged incomplete dispatcher")?;
    if !error
        .to_string()
        .contains("CLI default groups and isolated profiles differ")
    {
        return Err(format!("unexpected dispatcher error: {error}").into());
    }
    Ok(())
}

#[test]
fn release_builds_do_not_unify_features_across_executables() -> Result<()> {
    let directory = directory()?;
    let root = &directory.0;
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
members = ["shared", "observer", "publisher"]
resolver = "3"
"#,
    )?;
    fs::create_dir_all(root.join("shared/src"))?;
    fs::write(
        root.join("shared/Cargo.toml"),
        r#"[package]
name = "shared"
version = "0.1.0"
edition = "2024"
[features]
observer = []
publisher = []
"#,
    )?;
    fs::write(
        root.join("shared/src/lib.rs"),
        r#"#[cfg(all(feature = "observer", feature = "publisher"))]
compile_error!("both programs' capabilities reached one executable");
pub fn role() {}
"#,
    )?;
    let selections = ["observer", "publisher"].map(|name| -> Result<Selection> {
        let package = root.join(name);
        fs::create_dir_all(package.join("src"))?;
        fs::write(
            package.join("Cargo.toml"),
            format!(
                r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
[dependencies]
shared = {{ path = "../shared", features = ["{name}"] }}
"#
            ),
        )?;
        fs::write(package.join("src/main.rs"), "fn main() { shared::role(); }")?;
        Ok(Selection {
            directory: name,
            features: Features::Default,
            artifacts: vec![(name, Location::Bin)],
        })
    });
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(&cargo)
        .current_dir(root)
        .args(["generate-lockfile", "--offline"])
        .status()?;
    if !status.success() {
        return Err("could not lock the local fixture".into());
    }
    let plan = Plan::from_metadata(
        &package_metadata(&cargo, root)?,
        selections.into_iter().collect::<Result<Vec<_>>>()?,
    )?;
    let target = Target::resolve(None)?;
    let built = plan.build(
        &cargo,
        root,
        &target.triple,
        target.executable_suffix(),
        NonZeroUsize::new(1),
    )?;
    let actual: BTreeSet<_> = built.iter().map(|artifact| artifact.name).collect();
    if actual != BTreeSet::from(["observer", "publisher"]) {
        return Err("release plan did not produce both isolated executables".into());
    }
    Ok(())
}
