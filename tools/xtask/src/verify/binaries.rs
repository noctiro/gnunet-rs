//! Resolve program paths from the Cargo build that produced them.
use super::{CheckResult, Recorder};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::BufRead,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy)]
pub(super) struct Binary {
    pub package: &'static str,
    pub manifest: &'static str,
    pub name: &'static str,
}

#[cfg(unix)]
pub(super) const ARM_HELPER: Binary = Binary {
    package: "gnunet-arm-client-host",
    manifest: "adapters/arm-client-std/Cargo.toml",
    name: "gnunet-arm-spawn-helper",
};

pub(super) fn build<const N: usize>(
    recorder: &mut Recorder,
    binaries: [Binary; N],
    profile: &[&str],
) -> CheckResult<[PathBuf; N]> {
    let mut command = Command::new("cargo");
    command
        .args([
            "build",
            "--locked",
            "--message-format=json-render-diagnostics",
        ])
        .args(profile);
    for package in binaries
        .map(|bin| bin.package)
        .into_iter()
        .collect::<BTreeSet<_>>()
    {
        command.args(["-p", package]);
    }
    for binary in binaries {
        command.args(["--bin", binary.name]);
    }
    let root = std::env::current_dir()?;
    recorder.read_stdout(&mut command, |messages| {
        executable_paths(
            messages,
            binaries.map(|bin| (root.join(bin.manifest), bin.name)),
        )
    })
}

fn executable_paths<const N: usize>(
    messages: impl BufRead,
    expected: [(PathBuf, &str); N],
) -> CheckResult<[PathBuf; N]> {
    let mut paths = std::array::from_fn(|_| PathBuf::new());
    let mut finished = false;
    for line in messages.lines() {
        let row: Value = serde_json::from_str(&line?)?;
        if finished {
            return Err("unexpected Cargo message after build-finished".into());
        }
        if row["reason"] == "build-finished" {
            if row["success"] != true {
                return Err("Cargo reported an unsuccessful build".into());
            }
            finished = true;
            continue;
        }
        if row["reason"] != "compiler-artifact"
            || row["profile"]["test"] != false
            || !row["target"]["kind"]
                .as_array()
                .is_some_and(|kind| kind == &["bin"])
        {
            continue;
        }
        let Some(index) = expected.iter().position(|(manifest, name)| {
            row["manifest_path"].as_str().map(Path::new) == Some(manifest.as_path())
                && row["target"]["name"].as_str() == Some(*name)
        }) else {
            continue;
        };
        let name = expected[index].1;
        let path = row["executable"]
            .as_str()
            .map(Path::new)
            .filter(|path| path.is_absolute() && path.is_file())
            .ok_or_else(|| format!("Cargo reported no usable executable for {name}"))?;
        if !paths[index].as_os_str().is_empty() {
            return Err(format!("multiple Cargo artifacts for {name}").into());
        }
        paths[index] = path.to_owned();
    }
    if !finished {
        return Err("Cargo output has no successful build-finished message".into());
    }
    for ((_, name), path) in expected.iter().zip(&paths) {
        if path.as_os_str().is_empty() {
            return Err(format!("Cargo did not report {name} from its selected manifest").into());
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_completed_build_can_supply_the_requested_program() -> CheckResult<()> {
        let actual = std::env::current_exe()?;
        let manifest = actual.with_file_name("Cargo.toml");
        let expected = [(manifest.clone(), "client")];
        let artifact = json!({"reason":"compiler-artifact", "manifest_path":manifest,
            "target":{"name":"client","kind":["bin"]},"profile":{"test":false},"executable":actual});
        let done = json!({"reason":"build-finished","success":true});
        let select = |rows: &[&Value]| {
            let stream = rows
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            executable_paths(stream.as_bytes(), expected.clone())
        };
        if select(&[&artifact, &done])? != [actual] {
            return Err("Cargo artifact selector returned a different program".into());
        }
        let mut wrong_package = artifact.clone();
        wrong_package["manifest_path"] = json!("another/Cargo.toml");
        let mut test = artifact.clone();
        test["profile"]["test"] = Value::Bool(true);
        let failed = json!({"reason":"build-finished","success":false});
        for (case, rows) in [
            (
                "another manifest or test target",
                &[&wrong_package, &test, &done][..],
            ),
            ("duplicate artifact", &[&artifact, &artifact, &done]),
            ("missing build result", &[&artifact]),
            ("unsuccessful build", &[&artifact, &failed]),
            ("artifact after build result", &[&done, &artifact]),
        ] {
            if select(rows).is_ok() {
                return Err(format!("Cargo artifact selector accepted {case}").into());
            }
        }
        Ok(())
    }
}
