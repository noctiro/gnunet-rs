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
const WATCH_SERVICE: &str = "GNUNET_WATCH_SERVICE";
const WATCH_CLIENT: &str = "GNUNET_WATCH_CLIENT";
const WATCH_BUILD: &str = "GNUNET_WATCH_RUST_BUILD";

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

struct ComponentBaseline {
    source: PathBuf,
    cli: CheckResult<PathBuf>,
}

pub(super) fn components(recorder: &mut Recorder) -> CheckResult<()> {
    let source = |recorder: &mut Recorder, variable| {
        recorder.check(variable, || {
            input(
                variable,
                env::var_os(variable),
                "a pinned source checkout",
                Path::is_dir,
            )
        })
    };
    let output = output_directory("reference")?;
    let baseline = source(recorder, "GNUNET_REFERENCE_SOURCE");
    let configuration = source(recorder, "GNUNET_CONFIG_REFERENCE_SOURCE");
    let baseline = baseline.map(|source| ComponentBaseline {
        source,
        cli: binaries::build(recorder, [CLI], &[]).map(|[cli]| cli),
    });
    run_components(baseline, configuration, &output, |args| {
        recorder.command("python3", args)
    })
}

fn run_components(
    baseline: CheckResult<ComponentBaseline>,
    configuration: CheckResult<PathBuf>,
    output: &Path,
    mut run: impl FnMut(&[OsString]) -> CheckResult<()>,
) -> CheckResult<()> {
    let (interop, baseline) = match baseline {
        Ok(ComponentBaseline { source, cli }) => {
            let result = cli.and_then(|cli| {
                run(&[
                    "tools/interop/run_reference.py".into(),
                    "--source".into(),
                    source.as_os_str().into(),
                    "--binary".into(),
                    cli.into_os_string(),
                    "--output".into(),
                    output.into(),
                ])
            });
            (result, Ok(source))
        }
        Err(error) => (Ok(()), Err(error)),
    };
    let mut oracle = |script: &str, source: PathBuf, directory: &str| {
        run(&[
            script.into(),
            "--source".into(),
            source.into_os_string(),
            "--output".into(),
            output.join(directory).into_os_string(),
        ])
    };
    let configuration = configuration.and_then(|source| {
        oracle(
            "adapters/config-std/tests/upstream_oracle.py",
            source,
            "configuration",
        )
    });
    let statistics = baseline.and_then(|source| {
        oracle(
            "adapters/statistics-store/tests/upstream_oracle.py",
            source,
            "statistics-store",
        )
    });
    interop.and(configuration).and(statistics)
}

struct WatchBuild {
    service: PathBuf,
    statistics: PathBuf,
    target_dir: PathBuf,
}

impl WatchBuild {
    fn resolve(
        service: Option<OsString>,
        statistics: Option<OsString>,
        build: Option<OsString>,
    ) -> CheckResult<Option<Self>> {
        let (service, statistics) = match (service, statistics) {
            (None, None) => return Ok(None),
            (Some(service), Some(statistics)) => (service, statistics),
            _ => return Err(format!("set {WATCH_SERVICE} and {WATCH_CLIENT} together").into()),
        };
        let absolute = |value: &OsString| Path::new(value).is_absolute();
        let service = input(
            WATCH_SERVICE,
            Some(service).filter(absolute),
            "an absolute gnunet-service-statistics path",
            Path::is_file,
        )?;
        let statistics = input(
            WATCH_CLIENT,
            Some(statistics).filter(absolute),
            "an absolute gnunet-statistics path",
            Path::is_file,
        )?;
        let target_dir = input(
            WATCH_BUILD,
            build.filter(absolute),
            "an absolute WATCH build directory",
            Path::is_dir,
        )?
        .join("target");
        let debug = target_dir.join("debug");
        if service != debug.join(STATISTICS_SERVICE.name)
            || statistics != debug.join(STATISTICS.name)
        {
            return Err(format!(
                "both WATCH actors must be from the native Cargo output under {WATCH_BUILD}/target/debug"
            )
            .into());
        }
        Ok(Some(Self {
            service,
            statistics,
            target_dir,
        }))
    }
}

pub(super) fn statistics(recorder: &mut Recorder) -> CheckResult<()> {
    let variable = "GNUNET_REFERENCE_BUILD";
    let receipt = input(
        variable,
        env::var_os(variable),
        "the pinned build-result.json",
        Path::is_file,
    )?;
    let mut profile = vec![
        "--no-default-features",
        "--features",
        "gnunet-cli/statistics",
    ];
    let actors = if let Some(watch) = WatchBuild::resolve(
        env::var_os(WATCH_SERVICE),
        env::var_os(WATCH_CLIENT),
        env::var_os(WATCH_BUILD),
    )? {
        let target_dir = watch
            .target_dir
            .to_str()
            .ok_or("WATCH target directory is not UTF-8")?;
        profile.extend(["--offline", "--target-dir", target_dir]);
        let [cli] = binaries::build(recorder, [CLI], &profile)?;
        if cli != watch.target_dir.join("debug").join(CLI.name) {
            return Err(format!(
                "CLI is outside the native WATCH Cargo output: {}",
                cli.display()
            )
            .into());
        }
        [cli, watch.statistics, watch.service]
    } else {
        profile.extend(["--target-dir", "target/daemon-reference-build"]);
        binaries::build(recorder, [CLI, STATISTICS, STATISTICS_SERVICE], &profile)?
    };
    let output = output_directory("reference-daemons")?;
    recorder.command("python3", &statistics_command(&receipt, actors, &output))?;
    writeln!(
        io::stdout().lock(),
        "reference report: {}",
        output.join("result.json").display()
    )?;
    Ok(())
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
    fn component_failure_does_not_skip_independent_oracles() {
        let root = PathBuf::from("baseline checkout");
        let config = PathBuf::from("configuration checkout");
        let cli = PathBuf::from("custom target/cli");
        let output = Path::new("run output");
        let mut commands = Vec::new();
        let baseline = ComponentBaseline {
            source: root.clone(),
            cli: Ok(cli),
        };
        let result = run_components(Ok(baseline), Ok(config.clone()), output, |args| {
            commands.push(args.to_vec());
            if commands.len() == 1 {
                Err("interop failed".into())
            } else {
                Ok(())
            }
        });
        assert!(result.is_err_and(|error| error.to_string() == "interop failed"));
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
            assert_eq!(command[2], source.as_os_str());
            assert_eq!(command[4], output.join(directory));
        }
    }

    #[test]
    fn failed_cli_and_missing_sources_skip_only_dependent_oracles() {
        const CONFIGURATION: &str = "adapters/config-std/tests/upstream_oracle.py";
        const STATISTICS: &str = "adapters/statistics-store/tests/upstream_oracle.py";
        let path = Path::new("run output");
        let baseline = |cli| {
            Ok(ComponentBaseline {
                source: PathBuf::from("baseline"),
                cli,
            })
        };
        for (baseline, configuration, expected) in [
            (
                baseline(Err("CLI build failed".into())),
                Ok(PathBuf::from("config")),
                &[CONFIGURATION, STATISTICS][..],
            ),
            (
                Err("baseline unavailable".into()),
                Ok(PathBuf::from("config")),
                &[CONFIGURATION][..],
            ),
            (
                baseline(Ok(PathBuf::from("CLI"))),
                Err("configuration unavailable".into()),
                &["tools/interop/run_reference.py", STATISTICS][..],
            ),
        ] {
            let mut commands = Vec::new();
            let result = run_components(baseline, configuration, path, |args| {
                commands.push(args[0].clone());
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(
                commands,
                expected.iter().map(OsString::from).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn statistics_command_binds_pinned_origin_and_actor_paths() {
        let output = Path::new("run output");
        let args = statistics_command(
            Path::new("pinned/receipt"),
            [
                "target/debug/cli",
                "target/debug/client",
                "target/debug/service",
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
                "target/debug/cli",
                "--rust-statistics",
                "target/debug/client",
                "--rust-service",
                "target/debug/service",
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

    #[test]
    fn reuse_requires_both_actors_from_one_native_build() -> CheckResult<()> {
        use std::fs;

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            env::temp_dir().join(format!("gnunet-watch-test-{}-{nonce}", std::process::id()));
        fs::create_dir(&root)?;
        let result = (|| -> CheckResult<()> {
            let root = root.canonicalize()?;
            let as_arg = |path: &Path| Some(path.as_os_str().to_owned());
            let target_dir = root.join("target");
            let debug = target_dir.join("debug");
            fs::create_dir_all(&debug)?;
            let service = debug.join(STATISTICS_SERVICE.name);
            let statistics = debug.join(STATISTICS.name);
            let explicit_target = target_dir.join("aarch64-unknown-linux-gnu").join("debug");
            fs::create_dir_all(&explicit_target)?;
            let misplaced = explicit_target.join(STATISTICS.name);
            for path in [&service, &statistics, &misplaced] {
                fs::write(path, [])?;
            }
            assert!(WatchBuild::resolve(None, None, as_arg(&root))?.is_none());
            assert!(WatchBuild::resolve(as_arg(&service), None, as_arg(&root)).is_err());
            assert!(
                WatchBuild::resolve(as_arg(&service), as_arg(&misplaced), as_arg(&root)).is_err()
            );
            assert!(WatchBuild::resolve(as_arg(&service), as_arg(&statistics), None).is_err());
            let plan = WatchBuild::resolve(as_arg(&service), as_arg(&statistics), as_arg(&root))?
                .ok_or("missing WATCH reuse plan")?;
            assert_eq!(plan.target_dir, target_dir);
            assert_eq!(plan.service, service);
            assert_eq!(plan.statistics, statistics);
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(root);
        result?;
        cleanup?;
        Ok(())
    }
}
