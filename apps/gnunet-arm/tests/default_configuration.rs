//! Run the normal command with the user's default configuration as the only entry point.
use std::{fs, io, process::Command};

#[test]
fn info_uses_home_configuration_without_an_xdg_override() -> io::Result<()> {
    let home = gnunet_test_fixtures::private_directory()?;
    let config = home.path().join(".config");
    let defaults = home.path().join("defaults");
    fs::create_dir(&config)?;
    fs::create_dir(&defaults)?;
    fs::write(
        config.join("gnunet.conf"),
        b"[PATHS]\nGNUNET_HOME = $HOME\n[arm]\nUNIXPATH = $HOME/missing.sock\n",
    )?;
    let result = Command::new(env!("CARGO_BIN_EXE_gnunet-arm"))
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("GNUNET_PREFIX", home.path())
        .env("GNUNET_BASE_CONFIG", defaults)
        .env("LC_ALL", "C")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("GNUNET_ARGS")
        .args(["--info", "--timeout", "2s"])
        .output()?;
    if result.status.code() == Some(4)
        && result
            .stderr
            .ends_with(b"Cannot list services: ARM is not running.\n")
    {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "expected the missing ARM service, got {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        )))
    }
}
