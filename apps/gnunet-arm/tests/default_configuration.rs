//! Load the installed defaults and the user's default configuration.
use std::{fs, io, process::Command};

#[test]
fn info_uses_installed_defaults_and_home_configuration() -> io::Result<()> {
    let home = gnunet_test_fixtures::private_directory()?;
    let config = home.path().join(".config");
    let defaults = home.path().join("share/gnunet/config.d");
    fs::create_dir(&config)?;
    fs::create_dir_all(&defaults)?;
    fs::write(
        defaults.join("paths.conf"),
        b"[PATHS]\nGNUNET_HOME = $HOME\n",
    )?;
    fs::write(
        config.join("gnunet.conf"),
        b"[arm]\nUNIXPATH = $HOME/missing.sock\n",
    )?;
    let result = Command::new(env!("CARGO_BIN_EXE_gnunet-arm"))
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("GNUNET_PREFIX", home.path())
        .env_remove("GNUNET_BASE_CONFIG")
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
