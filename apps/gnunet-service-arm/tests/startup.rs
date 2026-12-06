//! Process exit status for the standalone ARM SERVICE entry point.
#![cfg(any(unix, windows))]

use std::{
    fs, io,
    path::Path,
    process::{Command, Output},
};

const ARM: &str = env!("CARGO_BIN_EXE_gnunet-service-arm");

fn run_arm(home: &Path, config: Option<&Path>, detach: bool) -> io::Result<Output> {
    let mut command = Command::new(ARM);
    command
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GNUNET_BASE_CONFIG", home.join("config.d"));
    if let Some(config) = config {
        command.arg("-c").arg(config);
    }
    if detach {
        command.arg("-d");
    }
    command.output()
}

#[test]
fn unusable_configuration_gets_service_exit_status() -> io::Result<()> {
    let home = gnunet_test_fixtures::private_directory()?;
    let absent = home.path().join("absent.conf");
    let broken = home.path().join("broken.conf");
    fs::create_dir(home.path().join("config.d"))?;
    fs::write(&broken, b"[arm]\nmalformed configuration\n")?;
    let modes: &[bool] = if cfg!(unix) { &[false, true] } else { &[false] };
    for config in [&absent, &broken] {
        for &detach in modes {
            let output = run_arm(home.path(), Some(config), detach)?;
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(2),
                "{config:?}, -d={detach}: {error}"
            );
            assert!(output.stdout.is_empty());
            assert!(error.contains(config.to_string_lossy().as_ref()), "{error}");
        }
    }
    Ok(())
}

#[test]
fn explicit_configuration_reaches_arm_policy_without_loading_the_user_default() -> io::Result<()> {
    let home = gnunet_test_fixtures::private_directory()?;
    let explicit = home.path().join("explicit.conf");
    fs::create_dir(home.path().join("config.d"))?;
    fs::write(
        home.path().join("gnunet.conf"),
        b"malformed configuration\n",
    )?;
    fs::write(&explicit, b"[arm-rust]\nFRAME_BYTES = 3\n")?;
    let default = run_arm(home.path(), None, false)?;
    assert_eq!(
        default.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&default.stderr)
    );
    let output = run_arm(home.path(), Some(&explicit), false)?;
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(
        error.contains("invalid finite ARM resource profile"),
        "{error}"
    );
    Ok(())
}
