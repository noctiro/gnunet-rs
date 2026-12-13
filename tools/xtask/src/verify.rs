//! Current official implementation matrix; external reference runs are explicit.
use std::{
    error::Error,
    io::{self, Write},
    path::Path,
    process::Command,
};
mod binaries;
mod output;
mod reference;
use output::{Recorder, combine};

type CheckResult<T> = Result<T, Box<dyn Error>>;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Format,
    Policy,
    Lint,
    Tools,
    Profiles,
    Portable,
    Runtime,
    Test,
    Embedded,
    Postgres,
    Reference,
    DaemonReference,
}
const DEFAULT: &[Stage] = &[
    Stage::Format,
    Stage::Policy,
    Stage::Tools,
    Stage::Lint,
    Stage::Profiles,
    Stage::Portable,
    Stage::Test,
    Stage::Embedded,
];
const SOURCE: &[Stage] = &[Stage::Format, Stage::Policy];
const NATIVE_CHECKS: [Stage; 3] = [Stage::Portable, Stage::Profiles, Stage::Lint];
const RUNTIME_STARTUP_TESTS: &[&str] = &[
    "cargo",
    "test",
    "-p",
    "gnunet-service-runtime",
    "-p",
    "gnunet-service-startup",
    "-p",
    "gnunet-statistics-host",
    "-p",
    "gnunet-statistics-store",
    "-p",
    "gnunet-service-statistics",
    "--all-targets",
    "--all-features",
    "--locked",
];
// One 32-bit target complements the desktop Clippy coverage for layout-dependent lints.
const EMBEDDED_LAYOUT_TARGET: &str = "thumbv7em-none-eabi";
const USAGE: &str = "expected verify [all|source|native|native-checks|format|lint|tools|profiles|portable|runtime|test|embedded|postgres|reference|daemon-reference] [--log-dir PATH]; postgres requires GNUNET_TEST_POSTGRES_DSN; reference requires GNUNET_REFERENCE_SOURCE and GNUNET_CONFIG_REFERENCE_SOURCE; daemon-reference requires GNUNET_REFERENCE_BUILD";

impl Stage {
    const fn name(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Policy => "policy",
            Self::Lint => "lint",
            Self::Tools => "tools",
            Self::Profiles => "profiles",
            Self::Portable => "portable",
            Self::Runtime => "runtime",
            Self::Test => "test",
            Self::Embedded => "embedded",
            Self::Postgres => "postgres",
            Self::Reference => "reference",
            Self::DaemonReference => "daemon-reference",
        }
    }
}

struct Options<'a> {
    group: &'a str,
    log_dir: Option<&'a Path>,
}

fn options(args: &[String]) -> CheckResult<Options<'_>> {
    let mut group = None;
    let mut log_dir = None;
    let mut args = args.iter();
    while let Some(argument) = args.next() {
        if argument == "--log-dir" && log_dir.is_none() {
            let value = args
                .next()
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .ok_or(USAGE)?;
            log_dir = Some(Path::new(value));
        } else if !argument.starts_with('-') && group.is_none() {
            group = Some(argument.as_str());
        } else {
            return Err(USAGE.into());
        }
    }
    Ok(Options {
        group: group.unwrap_or("all"),
        log_dir,
    })
}

fn stages(group: Option<&str>) -> CheckResult<Vec<Stage>> {
    Ok(match group {
        None | Some("all") => DEFAULT.to_vec(),
        Some("source") => SOURCE.to_vec(),
        Some("native") => NATIVE_CHECKS.into_iter().chain([Stage::Test]).collect(),
        Some("native-checks") => NATIVE_CHECKS.to_vec(),
        Some("format") => vec![Stage::Format],
        Some("lint") => vec![Stage::Lint],
        Some("tools") => vec![Stage::Tools],
        Some("profiles") => vec![Stage::Profiles],
        Some("portable") => vec![Stage::Portable],
        Some("runtime") => vec![Stage::Runtime],
        Some("test") => vec![Stage::Test],
        Some("embedded") => vec![Stage::Embedded],
        Some("postgres") => vec![Stage::Postgres],
        Some("reference") => vec![Stage::Reference],
        Some("daemon-reference") => vec![Stage::DaemonReference],
        Some(_) => return Err(USAGE.into()),
    })
}
fn commands(stage: Stage) -> Vec<Vec<&'static str>> {
    match stage {
        Stage::Format => Vec::new(),
        Stage::Policy => vec![vec![
            "cargo",
            "test",
            "--locked",
            "-p",
            "xtask",
            "--",
            "cargo_selection::",
            "checks::",
            "conformance::tests::",
            "profiles::",
            "node_stage::tests::",
            "node_stage::build::tests::",
            "node_stage::image::",
            "licenses::tests::",
            "verify::tests::",
        ]],
        Stage::Lint => vec![
            vec![
                "cargo",
                "clippy",
                "--keep-going",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            vec![
                "cargo",
                "doc",
                "--keep-going",
                "--workspace",
                "--lib",
                "--all-features",
                "--no-deps",
                "--locked",
            ],
        ],
        Stage::Profiles => crate::profiles::commands(),
        Stage::Runtime => vec![
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-namecache-client-host",
                "-p",
                "gnunet-dht-client-host",
                "-p",
                "gnunet-core-client-host",
                "-p",
                "gnunet-seti-client-host",
                "-p",
                "gnunet-setu-client-host",
                "-p",
                "gnunet-rps-client-host",
                "-p",
                "gnunet-messenger-client-host",
                "-p",
                "gnunet-set-client-host",
                "-p",
                "gnunet-scalarproduct-client-host",
                "-p",
                "gnunet-consensus-client-host",
                "-p",
                "gnunet-abd-client-host",
                "-p",
                "gnunet-secretsharing-client-host",
                "-p",
                "gnunet-conversation-client-host",
                "-p",
                "gnunet-nat-client-host",
                "-p",
                "gnunet-dns-client-host",
                "-p",
                "gnunet-nse-client-host",
                "--all-targets",
                "--all-features",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-pils",
                "--no-default-features",
                "--features",
                "shared-frame",
                "--test",
                "client_storage",
                "--test",
                "shared_client",
                "--locked",
            ],
            vec![
                "cargo",
                "check",
                "-p",
                "gnunet",
                "--no-default-features",
                "--features",
                "official-namecache-client,official-pils-client,official-dht-client,official-core-client,official-seti-client,official-setu-client,official-rps-client,official-messenger-client,official-set-client,official-scalarproduct-client,official-consensus-client,official-abd-client,official-secretsharing-client,official-conversation-client,official-nat-client,official-dns-client,official-nse-client,official-fs,official-fs-extraction,official-fs-network,official-fs-auto-share,official-fs-server,official-datastore-server",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-fs-host",
                "-p",
                "gnunet-extractor-host",
                "-p",
                "gnunet-auto-share",
                "-p",
                "gnunet-service-fs",
                "-p",
                "gnunet-cadet-host",
                "-p",
                "gnunet-snapshot-host",
                "-p",
                "gnunet-identity-host",
                "-p",
                "gnunet-namestore-host",
                "-p",
                "gnunet-namestore-storage",
                "-p",
                "gnunet-service-identity",
                "--features",
                "gnunet-fs-host/auto-share,gnunet-fs-host/server,gnunet-cadet-host/peer-engine",
                "--all-targets",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-datastore-host",
                "--no-default-features",
                "--features",
                "backend,client,server",
                "--all-targets",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-service-datastore",
                "-p",
                "gnunet-service-namecache",
                "-p",
                "gnunet-service-namestore",
                "-p",
                "gnunet-namestore-dbtool",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-extractor-host",
                "--doc",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-config",
                "-p",
                "gnunet-native",
                "--all-targets",
                "--all-features",
                "--locked",
                "--no-fail-fast",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-client-host",
                "--lib",
                "--test",
                "transport",
                "--test",
                "presence",
                "--all-features",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-cli",
                "--no-default-features",
                "--features",
                "cadet,did,fs,identity,namestore,peerstore,reclaim,regex,revocation,statistics,transport,vpn",
                "--all-targets",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-resolver-broker",
                "--test",
                "tcp",
                "--all-features",
                "--locked",
            ],
            vec![
                "cargo",
                "test",
                "-p",
                "gnunet-resolver-host",
                "--test",
                "tcp",
                "--test",
                "loopback",
                "--test",
                "recovery",
                "--all-features",
                "--locked",
            ],
            vec![
                "cargo",
                "run",
                "-p",
                "gnunet-service-resolver",
                "--bin",
                "gnunet-service-resolver",
                "--all-features",
                "--locked",
                "--",
                "--help",
            ],
        ],
        Stage::Test => vec![vec![
            "cargo",
            "test",
            "--workspace",
            "--all-features",
            "--locked",
            "--no-fail-fast",
        ]],
        Stage::Postgres => [
            &["gnunet-postgres-host", "--test", "session"][..],
            &[
                "gnunet-datastore-host",
                "--features",
                "postgres",
                "--test",
                "postgres",
            ],
            &[
                "gnunet-dht-service-host",
                "--features",
                "postgres",
                "--lib",
                "::postgres::",
            ],
            &["gnunet-service-namecache", "--test", "normal_process"],
            &[
                "gnunet-namestore-host",
                "--features",
                "postgres",
                "--test",
                "native",
                "postgres_batch_monitor_writer_lease_and_restart",
            ],
        ]
        .into_iter()
        .map(|selection| {
            ["cargo", "test", "--locked", "-p"]
                .into_iter()
                .chain(selection.iter().copied())
                .chain(["--", "--ignored"])
                .collect()
        })
        .collect(),
        Stage::Tools => vec![vec!["python3", "-B", "tools/check_tools.py"]],
        Stage::Portable => {
            let packages: Vec<_> = crate::checks::portable_packages().collect();
            let mut commands = Vec::new();
            for feature_flag in ["--no-default-features", "--all-features"] {
                let mut command = vec!["cargo", "test", "--locked", "--no-fail-fast", feature_flag];
                for package in &packages {
                    command.extend(["-p", *package]);
                }
                // Keep native feature unification out of the facade's base API.
                if feature_flag == "--no-default-features" {
                    command.extend(["-p", "gnunet"]);
                }
                commands.push(command);
            }
            for tier in ["portable,alloc", "portable,std"] {
                commands.push(vec![
                    "cargo",
                    "test",
                    "-p",
                    "gnunet",
                    "--no-default-features",
                    "--features",
                    tier,
                    "--locked",
                ]);
            }
            commands
        }
        Stage::Embedded => {
            let mut checks: Vec<_> = crate::checks::embedded_targets()
                .flat_map(|target| {
                    [
                        vec![
                            "cargo",
                            "check",
                            "-p",
                            "gnunet",
                            "--no-default-features",
                            "--target",
                            target,
                            "--locked",
                        ],
                        vec![
                            "cargo",
                            "check",
                            "--manifest-path",
                            "tests/embedded/noalloc/Cargo.toml",
                            "--no-default-features",
                            "--target",
                            target,
                            "--locked",
                        ],
                    ]
                })
                .collect();
            checks.push(vec![
                "cargo",
                "clippy",
                "-p",
                "gnunet-tcp-communicator-core",
                "-p",
                "gnunet-setu",
                "--lib",
                "--no-default-features",
                "--target",
                EMBEDDED_LAYOUT_TARGET,
                "--locked",
                "--",
                "-D",
                "warnings",
            ]);
            checks
        }
        Stage::Reference | Stage::DaemonReference => Vec::new(),
    }
}
fn check_platform(stages: &[Stage], unix: bool) -> CheckResult<()> {
    if !unix
        && stages.iter().any(|stage| {
            matches!(
                stage,
                Stage::Tools | Stage::Reference | Stage::DaemonReference
            )
        })
    {
        return Err("Python tool controls and official C reference groups require Unix; native Rust lint, workspace tests and focused runtime checks are available on every supported host".into());
    }
    Ok(())
}

pub(crate) fn verify_matrix(args: &[String]) -> CheckResult<()> {
    let options = options(args)?;
    let mut recorder = Recorder::new(options.group, options.log_dir)?;
    let result = (|| {
        let selected = stages(Some(options.group))?;
        check_platform(&selected, cfg!(unix))?;
        let mut result = Ok(());
        for stage in selected {
            let ready = recorder.begin_stage(stage.name()).and_then(|()| {
                writeln!(io::stdout().lock(), "verify {stage:?}")?;
                Ok(())
            });
            if ready.is_err() {
                return combine(result, ready);
            }
            result = result.and(verify_stage(stage, &mut recorder));
        }
        result
    })();
    let reported = recorder.finish(&result);
    combine(result, reported)
}

fn run_independent<T>(
    checks: impl IntoIterator<Item = T>,
    check: impl FnMut(T) -> CheckResult<()>,
) -> CheckResult<()> {
    // Record every result, keeping the first failure as the group error.
    checks.into_iter().map(check).fold(Ok(()), Result::and)
}

fn verify_stage(stage: Stage, recorder: &mut Recorder) -> CheckResult<()> {
    let run_commands = |recorder: &mut Recorder| {
        run_independent(commands(stage), |argv| run_command(recorder, &argv, None))
    };
    match stage {
        Stage::Format => {
            // A workspace manifest selects its members; --all would revisit path dependencies.
            let manifests = crate::worktree::workspace_manifests(Path::new("."))?;
            run_independent(manifests, |manifest| {
                recorder.run(
                    Command::new("cargo")
                        .args(["fmt", "--manifest-path"])
                        .arg(manifest)
                        .arg("--check"),
                )
            })
        }
        Stage::Reference => reference::components(recorder),
        Stage::DaemonReference => reference::statistics(recorder),
        Stage::Policy => {
            let policy = verify_policy(recorder);
            policy.and(run_commands(recorder))
        }
        Stage::Runtime => {
            let focused = run_commands(recorder);
            focused.and(run_with_arm_helper(recorder, [RUNTIME_STARTUP_TESTS]))
        }
        Stage::Test => {
            // Policy fixtures inspect all targets with Cargo tree in offline mode.
            recorder.command("cargo", &["fetch", "--locked"])?;
            let commands = commands(stage);
            run_with_arm_helper(recorder, commands.iter().map(Vec::as_slice))
        }
        Stage::Postgres => {
            recorder.check("postgres-database", || {
                if std::env::var("GNUNET_TEST_POSTGRES_DSN").is_ok_and(|dsn| !dsn.trim().is_empty())
                {
                    return Ok(());
                }
                Err("set GNUNET_TEST_POSTGRES_DSN to a newly created disposable database".into())
            })?;
            run_commands(recorder)
        }
        _ => run_commands(recorder),
    }
}

fn verify_policy(recorder: &mut Recorder) -> CheckResult<()> {
    use crate::checks;
    type PolicyCheck = (&'static str, fn() -> CheckResult<()>);
    let checks: [PolicyCheck; 6] = [
        ("dependencies", || checks::check_deps(None)),
        ("features", checks::check_features),
        ("noalloc-graph", checks::check_noalloc),
        ("lint-policy", checks::check_lints),
        ("implementation-paths", || {
            crate::conformance::check_implementation_paths(Path::new("."))
        }),
        (
            "external-status",
            crate::external_contracts::check_recorded_status,
        ),
    ];
    run_independent(checks, |(name, check)| recorder.check(name, check))
}

fn run_with_arm_helper<'a>(
    recorder: &mut Recorder,
    commands: impl IntoIterator<Item = &'a [&'static str]>,
) -> CheckResult<()> {
    #[cfg(unix)]
    let [arm_helper] = binaries::build(recorder, [binaries::ARM_HELPER], &[])?;
    #[cfg(unix)]
    let helper = Some(arm_helper.as_path());
    #[cfg(not(unix))]
    let helper = None;
    run_independent(commands, |argv| run_command(recorder, argv, helper))
}

fn run_command(
    recorder: &mut Recorder,
    argv: &[&str],
    arm_helper: Option<&Path>,
) -> CheckResult<()> {
    let (program, args) = argv.split_first().ok_or("empty matrix command")?;
    let mut command = Command::new(program);
    command.args(args);
    if let Some(helper) = arm_helper {
        command.env("GNUNET_TEST_ARM_SPAWN_HELPER", helper);
    }
    recorder.run(&mut command)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_and_native_contracts_partition_global_policy_from_native_work() -> CheckResult<()> {
        let source = stages(Some("source"))?;
        let native = stages(Some("native"))?;
        let mut hosted = stages(Some("native-checks"))?;
        hosted.extend(stages(Some("test"))?);
        if source != [Stage::Format, Stage::Policy]
            || hosted != native
            || native != [Stage::Portable, Stage::Profiles, Stage::Lint, Stage::Test]
            || native.iter().any(|stage| {
                matches!(
                    stage,
                    Stage::Format | Stage::Policy | Stage::Tools | Stage::Embedded
                )
            })
        {
            return Err("source checks and portable/native feature execution lost their independent contracts".into());
        }
        check_platform(&native, false)?;
        if stages(Some("lint"))? != [Stage::Lint] {
            return Err("native lint must not depend on source-policy tooling".into());
        }
        Ok(())
    }

    #[test]
    fn logging_arguments_are_explicit_and_never_absorb_another_option() -> CheckResult<()> {
        let arguments = ["native", "--log-dir", "target/ci/native"].map(String::from);
        let parsed = options(&arguments)?;
        if parsed.group != "native" || parsed.log_dir != Some(Path::new("target/ci/native")) {
            return Err("verification logging split the selected group or output path".into());
        }
        for invalid in [
            vec!["native", "--log-dir"],
            vec!["native", "--log-dir", "--other"],
            vec![
                "native",
                "--log-dir",
                "target/ci",
                "--log-dir",
                "target/other",
            ],
            vec!["native", "source"],
        ] {
            if options(&invalid.into_iter().map(String::from).collect::<Vec<_>>()).is_ok() {
                return Err("ambiguous verification options were accepted".into());
            }
        }
        Ok(())
    }
    #[test]
    fn native_rust_groups_are_available_on_every_host() -> CheckResult<()> {
        check_platform(
            &[
                Stage::Portable,
                Stage::Profiles,
                Stage::Runtime,
                Stage::Format,
                Stage::Embedded,
                Stage::Lint,
                Stage::Test,
            ],
            false,
        )?;
        check_platform(DEFAULT, true)?;
        if check_platform(DEFAULT, false).is_ok() {
            return Err(
                "Windows default verification must identify the Unix-only Python tool controls"
                    .into(),
            );
        }
        for stage in [Stage::Tools, Stage::Reference, Stage::DaemonReference] {
            if check_platform(&[stage], false).is_ok() {
                return Err(
                    format!("Unix-only group accepted on a non-Unix host: {stage:?}").into(),
                );
            }
        }
        Ok(())
    }
    #[test]
    fn default_matrix_covers_all_local_groups_and_never_silently_runs_reference() -> CheckResult<()>
    {
        if stages(None)? != DEFAULT || stages(Some("all"))? != DEFAULT {
            return Err("default matrix lost a required local group".into());
        }
        for (group, stage) in [
            ("format", Stage::Format),
            ("tools", Stage::Tools),
            ("profiles", Stage::Profiles),
            ("portable", Stage::Portable),
            ("runtime", Stage::Runtime),
            ("test", Stage::Test),
            ("embedded", Stage::Embedded),
            ("postgres", Stage::Postgres),
            ("reference", Stage::Reference),
            ("daemon-reference", Stage::DaemonReference),
        ] {
            if stages(Some(group))? != [stage] {
                return Err(format!("missing matrix group {group}").into());
            }
        }
        for removed in ["host", "legacy-native", "", "full"] {
            if stages(Some(removed)).is_ok() {
                return Err(format!("removed group accepted: {removed}").into());
            }
        }
        Ok(())
    }
    #[test]
    fn portable_profiles_isolate_core_features_from_native_adapters() -> CheckResult<()> {
        let commands = commands(Stage::Portable);
        for (index, command) in commands.iter().take(2).enumerate() {
            let flag = ["--no-default-features", "--all-features"][index];
            if !command.contains(&flag) || command.contains(&"--workspace") {
                return Err(
                    "portable feature profiles were unified with the native workspace".into(),
                );
            }
            let selected: Vec<_> = command
                .windows(2)
                .filter(|pair| pair[0] == "-p")
                .map(|pair| pair[1])
                .collect();
            for package in crate::checks::portable_packages() {
                if !selected.contains(&package) {
                    return Err(format!("portable core package omitted: {package}").into());
                }
            }
            if selected.contains(&"gnunet") != (index == 0) {
                return Err("facade native features entered portable CI".into());
            }
        }
        for tier in ["portable,alloc", "portable,std"] {
            if !commands
                .iter()
                .any(|command| command.windows(2).any(|pair| pair == ["--features", tier]))
            {
                return Err(format!("facade storage tier omitted: {tier}").into());
            }
        }
        Ok(())
    }
    #[test]
    fn embedded_checks_facade_and_independent_allocation_fixture() -> CheckResult<()> {
        let commands = commands(Stage::Embedded);
        if !crate::checks::embedded_targets().any(|target| target == EMBEDDED_LAYOUT_TARGET) {
            return Err("embedded layout lint target is not installed by CI".into());
        }
        for target in crate::checks::embedded_targets() {
            let target_jobs: Vec<_> = commands
                .iter()
                .filter(|command| command[1] == "check" && command.contains(&target))
                .collect();
            if target_jobs.len() != 2
                || target_jobs.iter().any(|command| {
                    !command.contains(&"--no-default-features") || !command.contains(&"--locked")
                })
            {
                return Err(format!("missing no-default locked target coverage: {target}").into());
            }
            if !target_jobs
                .iter()
                .any(|command| command.windows(2).any(|pair| pair == ["-p", "gnunet"]))
                || !target_jobs
                    .iter()
                    .any(|command| command.contains(&"tests/embedded/noalloc/Cargo.toml"))
            {
                return Err(format!("missing facade or allocation fixture: {target}").into());
            }
        }
        for package in ["gnunet-tcp-communicator-core", "gnunet-setu"] {
            if !commands.iter().any(|command| {
                command.starts_with(&["cargo", "clippy"])
                    && command.windows(2).any(|pair| pair == ["-p", package])
                    && command.contains(&EMBEDDED_LAYOUT_TARGET)
                    && command.contains(&"--no-default-features")
            }) {
                return Err(format!("missing 32-bit lint coverage: {package}").into());
            }
        }
        Ok(())
    }
}
