//! Inputs and process plans for comparisons with the official implementation.
use super::{
    CheckResult, Recorder,
    binaries::{self, Binary},
};
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const CLI: Binary = Binary {
    package: "gnunet-cli",
    manifest: "apps/gnunet-cli/Cargo.toml",
    name: "gnunet-cli",
};
const STATISTICS: Binary = Binary {
    name: "gnunet-statistics",
    ..CLI
};
const STATISTICS_SERVICE: Binary = Binary {
    package: "gnunet-service-statistics",
    manifest: "apps/gnunet-service-statistics/Cargo.toml",
    name: "gnunet-service-statistics",
};

fn input(
    variable: &str,
    value: Option<OsString>,
    expected: &str,
    matches: fn(&Path) -> bool,
) -> CheckResult<PathBuf> {
    let path = value
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| format!("{variable} must point to {expected}"))?;
    let path = path
        .canonicalize()
        .map_err(|error| format!("{variable} ({}): {error}", path.display()))?;
    if !matches(&path) {
        return Err(format!("{variable} must point to {expected}: {}", path.display()).into());
    }
    Ok(path)
}

fn output_directory(parent: &str) -> CheckResult<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(Path::new("target")
        .join(parent)
        .join(format!("{nanos}-{}", std::process::id())))
}

fn run(
    recorder: &mut Recorder,
    commands: impl IntoIterator<Item = Vec<OsString>>,
    output: &Path,
) -> CheckResult<()> {
    for args in commands {
        recorder.command("python3", &args)?;
    }
    writeln!(
        io::stdout().lock(),
        "reference report: {}",
        output.join("result.json").display()
    )?;
    Ok(())
}

pub(super) fn components(recorder: &mut Recorder) -> CheckResult<()> {
    let source = |variable| {
        input(
            variable,
            env::var_os(variable),
            "a pinned source checkout",
            Path::is_dir,
        )
    };
    let baseline = source("GNUNET_REFERENCE_SOURCE")?;
    let configuration = source("GNUNET_CONFIG_REFERENCE_SOURCE")?;
    let [cli] = binaries::build(recorder, [CLI], &[])?;
    let output = output_directory("reference")?;
    run(
        recorder,
        component_commands(&baseline, &configuration, &cli, &output),
        &output,
    )
}

fn component_commands(
    baseline: &Path,
    configuration: &Path,
    cli: &Path,
    output: &Path,
) -> Vec<Vec<OsString>> {
    let mut commands = vec![vec![
        "tools/interop/run_reference.py".into(),
        "--source".into(),
        baseline.into(),
        "--binary".into(),
        cli.into(),
        "--output".into(),
        output.into(),
    ]];
    for (script, source, directory) in [
        (
            "adapters/config-std/tests/upstream_oracle.py",
            configuration,
            "configuration",
        ),
        (
            "adapters/statistics-store/tests/upstream_oracle.py",
            baseline,
            "statistics-store",
        ),
    ] {
        commands.push(vec![
            script.into(),
            "--source".into(),
            source.into(),
            "--output".into(),
            output.join(directory).into(),
        ]);
    }
    commands
}

pub(super) fn statistics(recorder: &mut Recorder) -> CheckResult<()> {
    let variable = "GNUNET_REFERENCE_BUILD";
    let receipt = input(
        variable,
        env::var_os(variable),
        "the pinned build-result.json",
        Path::is_file,
    )?;
    let actors = binaries::build(
        recorder,
        [CLI, STATISTICS, STATISTICS_SERVICE],
        &[
            "--no-default-features",
            "--features",
            "gnunet-cli/statistics",
            "--target-dir",
            "target/daemon-reference-build",
        ],
    )?;
    recorder.check("external-status", || {
        crate::external_contracts::check_external_release([])
    })?;
    let output = output_directory("reference-daemons")?;
    run(
        recorder,
        [statistics_command(&receipt, actors, &output)],
        &output,
    )
}

fn statistics_command(
    receipt: &Path,
    [client, statistics, service]: [PathBuf; 3],
    output: &Path,
) -> Vec<OsString> {
    vec![
        "tools/reference/statistics_daemons.py".into(),
        "--reference".into(),
        receipt.into(),
        "--expect-origin".into(),
        "pinned".into(),
        "--rust-client".into(),
        client.into(),
        "--rust-statistics".into(),
        statistics.into(),
        "--rust-service".into(),
        service.into(),
        "--output".into(),
        output.into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_preserve_their_origin_and_actual_program_paths() {
        let root = Path::new("baseline checkout");
        let config = Path::new("configuration checkout");
        let cli = Path::new("custom target/cli");
        let output = Path::new("run output");
        let commands = component_commands(root, config, cli, output);
        assert_eq!(commands.len(), 3);
        assert_eq!(
            commands[0],
            [
                "tools/interop/run_reference.py",
                "--source",
                "baseline checkout",
                "--binary",
                "custom target/cli",
                "--output",
                "run output"
            ]
            .map(OsString::from)
        );
        for (command, source, directory) in [
            (&commands[1], config, "configuration"),
            (&commands[2], root, "statistics-store"),
        ] {
            assert_eq!(command[2], source);
            assert_eq!(command[4], output.join(directory));
        }
        let args = statistics_command(
            Path::new("pinned/receipt"),
            [
                "triple/debug/cli",
                "triple/debug/client",
                "triple/debug/service",
            ]
            .map(PathBuf::from),
            output,
        );
        assert_eq!(
            args,
            [
                "tools/reference/statistics_daemons.py",
                "--reference",
                "pinned/receipt",
                "--expect-origin",
                "pinned",
                "--rust-client",
                "triple/debug/cli",
                "--rust-statistics",
                "triple/debug/client",
                "--rust-service",
                "triple/debug/service",
                "--output",
                "run output"
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn missing_or_wrong_kind_inputs_identify_the_required_variable() {
        for value in [None, Some(OsString::new()), Some(OsString::from("."))] {
            assert!(
                input("GNUNET_REFERENCE_BUILD", value, "a receipt", Path::is_file)
                    .is_err_and(|err| err.to_string().contains("GNUNET_REFERENCE_BUILD"))
            );
        }
    }
}
