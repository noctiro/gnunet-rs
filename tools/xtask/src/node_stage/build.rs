//! Match compiler artifacts to their workspace package and Cargo target.
use super::{
    Result, Target,
    catalog::{self, Location, Selection},
};
use crate::cargo_selection::{Features, PackageSelection};
use crate::profiles::node::{NatHelpers, image_products};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

struct Unit {
    id: String,
    name: String,
    features: Features<'static>,
    targets: BTreeMap<&'static str, Location>,
}

fn image_selections(helpers: NatHelpers) -> impl Iterator<Item = Selection> {
    image_products(helpers).map(|(directory, selection)| Selection {
        directory,
        features: selection.features,
        artifacts: vec![(selection.package, Location::Bin)],
    })
}

pub(super) struct Plan {
    units: Vec<Unit>,
}

pub(super) struct Artifact {
    pub location: Location,
    pub name: &'static str,
    source: PathBuf,
    file: fs::File,
}

impl Artifact {
    pub(super) fn file(&self) -> &fs::File {
        &self.file
    }
}

pub(super) struct Artifacts(Vec<Artifact>);

impl Artifacts {
    pub(super) fn iter(&self) -> impl Iterator<Item = &Artifact> {
        self.0.iter()
    }
}

impl Unit {
    fn selection(&self) -> PackageSelection<'_> {
        PackageSelection::new(&self.name, self.features)
    }
}

impl Plan {
    pub(super) fn selections(&self) -> Vec<PackageSelection<'_>> {
        self.units.iter().map(Unit::selection).collect()
    }

    pub(super) fn resolve(cargo: &OsStr, root: &Path, target: &Target) -> Result<Self> {
        Self::desktop(&package_metadata(cargo, root)?, target)
    }

    fn desktop(metadata: &Value, target: &Target) -> Result<Self> {
        crate::profiles::cli::validate_declarations(metadata)?;
        Self::from_metadata(
            metadata,
            catalog::packages(target).flat_map(|rule| rule.builds(target)),
        )
    }

    pub(super) fn resolve_image(cargo: &OsStr, root: &Path, helpers: NatHelpers) -> Result<Self> {
        Self::from_metadata(&package_metadata(cargo, root)?, image_selections(helpers))
    }

    fn from_metadata(
        metadata: &Value,
        selections: impl IntoIterator<Item = Selection>,
    ) -> Result<Self> {
        // Cargo reports both paths in the same form; Windows callers can use a verbatim root.
        let root = Path::new(text(metadata, "workspace_root")?);
        let reported = metadata["packages"]
            .as_array()
            .ok_or("Cargo metadata has no packages")?;
        let mut units = Vec::new();
        let mut selected = BTreeSet::new();
        let mut names = BTreeSet::new();
        for rule in selections {
            let manifest = root.join(rule.directory).join("Cargo.toml");
            let package = reported
                .iter()
                .find(|entry| {
                    entry["manifest_path"].as_str().map(Path::new) == Some(manifest.as_path())
                })
                .ok_or_else(|| {
                    format!(
                        "node package absent from Cargo metadata: {}",
                        rule.directory
                    )
                })?;
            let id = text(package, "id")?;
            let name = text(package, "name")?;
            let declared = package["targets"]
                .as_array()
                .ok_or("Cargo package has no targets")?;
            let mut targets = BTreeMap::new();
            for (artifact, location) in rule.artifacts {
                if !declared
                    .iter()
                    .any(|entry| entry["name"] == artifact && matches_kind(entry, location))
                {
                    return Err(format!("{name} does not declare native target {artifact}").into());
                }
                if !names.insert(artifact) {
                    return Err(format!("more than one staged target is named {artifact}").into());
                }
                targets.insert(artifact, location);
            }
            if targets.is_empty() || !selected.insert((id, rule.features)) {
                return Err(format!("empty or duplicate Cargo selection for {name}").into());
            }
            units.push(Unit {
                id: id.to_owned(),
                name: name.to_owned(),
                features: rule.features,
                targets,
            });
        }
        if units.is_empty() {
            return Err("empty Cargo release plan".into());
        }
        Ok(Self { units })
    }

    pub(super) fn build(
        &self,
        cargo: &OsStr,
        root: &Path,
        triple: &str,
        executable_suffix: &str,
        jobs: Option<NonZeroUsize>,
    ) -> Result<Artifacts> {
        let mut artifacts = Vec::new();
        for unit in &self.units {
            artifacts.extend(unit.build(cargo, root, triple, executable_suffix, jobs)?.0);
        }
        Ok(Artifacts(artifacts))
    }

    pub(super) fn contains_libexec(&self, name: &str) -> bool {
        self.units
            .iter()
            .any(|unit| unit.targets.get(name) == Some(&Location::Libexec))
    }
}

impl Unit {
    fn build(
        &self,
        cargo: &OsStr,
        root: &Path,
        triple: &str,
        executable_suffix: &str,
        jobs: Option<NonZeroUsize>,
    ) -> Result<Artifacts> {
        let mut command = Command::new(cargo);
        command.current_dir(root).args([
            "build",
            "--locked",
            "--release",
            "--message-format=json-render-diagnostics",
            "--target",
            triple,
        ]);
        if let Some(jobs) = jobs {
            command.arg("--jobs").arg(jobs.to_string());
        }
        command.args(self.selection().args());
        for (&name, &location) in &self.targets {
            if location == Location::Nss {
                command.arg("--lib");
            } else {
                command.args(["--bin", name]);
            }
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let collected = (|| {
            let output = child.stdout.take().ok_or("missing Cargo artifact pipe")?;
            self.collect(BufReader::new(output), executable_suffix)
        })();
        let status = child.wait()?;
        if !status.success() {
            return Err(format!(
                "Cargo build for {} ({:?}) failed with {status}",
                self.name, self.features
            )
            .into());
        }
        collected
    }

    fn collect(&self, messages: impl BufRead, executable_suffix: &str) -> Result<Artifacts> {
        let mut artifacts = BTreeMap::<&'static str, Artifact>::new();
        let mut finished = false;
        for line in messages.lines() {
            let message: Value = serde_json::from_str(&line?)?;
            if finished {
                return Err("Cargo emitted messages after its terminal status".into());
            }
            if message["reason"] == "build-finished" {
                if message["success"] != true {
                    return Err(format!("Cargo did not finish building {}", self.name).into());
                }
                finished = true;
                continue;
            }
            if message["reason"] != "compiler-artifact" || message["profile"]["test"] != false {
                continue;
            }
            let id = text(&message, "package_id")?;
            if id != self.id {
                continue;
            }
            let declaration = &message["target"];
            let name = text(declaration, "name")?;
            let Some((&name, &location)) = self.targets.get_key_value(name) else {
                continue;
            };
            if !matches_kind(declaration, location) {
                continue;
            }
            let source = artifact_path(&message, name, location, executable_suffix)?;
            if let Some(old) = artifacts.get(name) {
                if old.source != source {
                    return Err(format!("ambiguous Cargo artifact for {name}").into());
                }
            } else {
                let file = fs::File::open(&source)?;
                let metadata = file.metadata()?;
                if !metadata.is_file() || metadata.len() == 0 {
                    return Err(format!("invalid opened Cargo artifact for {name}").into());
                }
                artifacts.insert(
                    name,
                    Artifact {
                        location,
                        name,
                        source,
                        file,
                    },
                );
            }
        }
        if !finished {
            return Err("Cargo did not report a successful complete native build".into());
        }
        for name in self.targets.keys() {
            if !artifacts.contains_key(name) {
                return Err(
                    format!("Cargo omitted native target {name} from {}", self.name).into(),
                );
            }
        }
        Ok(Artifacts(artifacts.into_values().collect()))
    }
}

fn package_metadata(cargo: &OsStr, root: &Path) -> Result<Value> {
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--no-deps", "--locked", "--format-version", "1"])
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err("Cargo could not resolve the native node packages".into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn matches_kind(target: &Value, location: Location) -> bool {
    let (key, expected) = match location {
        Location::Bin | Location::Libexec => ("kind", "bin"),
        Location::Nss => ("crate_types", "cdylib"),
    };
    target[key]
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value == expected))
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("Cargo metadata missing {key}").into())
}

fn artifact_path(
    message: &Value,
    name: &str,
    location: Location,
    executable_suffix: &str,
) -> Result<PathBuf> {
    let source = if location == Location::Nss {
        message["filenames"]
            .as_array()
            .and_then(|paths| {
                let mut paths = paths.iter().filter_map(Value::as_str).filter(|path| {
                    Path::new(path).file_name() == Some(OsStr::new("libnss_gns.so"))
                });
                let value = paths.next()?;
                paths.next().is_none().then_some(value)
            })
            .ok_or("missing unversioned GNU NSS artifact")?
    } else {
        let source = text(message, "executable")?;
        if Path::new(source).file_name() != Some(OsStr::new(&format!("{name}{executable_suffix}")))
        {
            return Err(format!("Cargo returned a different executable name for {name}").into());
        }
        source
    };
    let path = PathBuf::from(source);
    let metadata = fs::symlink_metadata(&path)?;
    if !path.is_absolute() || !metadata.is_file() || metadata.len() == 0 {
        return Err(format!("invalid Cargo artifact for {name}: {}", path.display()).into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests;
