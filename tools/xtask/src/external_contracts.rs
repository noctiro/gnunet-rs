//! External protocol inventory checks, separate from C API/helper coverage.
use std::{
    error::Error,
    ffi::OsString,
    path::Path,
    process::{Command, Stdio},
};

/// Canonical strict compatibility gate over external contracts. Unknown semantic
/// inventories remain blocking; C internal API/helper coverage is not consulted.
pub(crate) fn check_external_release(
    args: impl IntoIterator<Item = OsString>,
) -> Result<(), Box<dyn Error>> {
    run(args, Stdio::inherit())
}

pub(crate) fn check_recorded_status() -> Result<(), Box<dyn Error>> {
    // The source gate checks validity; check-conformance exposes the pending cases.
    run([], Stdio::null())
}

fn run(args: impl IntoIterator<Item = OsString>, stdout: Stdio) -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root absent")?;
    let mut command = Command::new("python3");
    command
        .current_dir(root)
        .args(["-B", "tools/external-contracts/release.py"])
        .args(args)
        .stdout(stdout);
    let status = command.status()?;
    if !status.success() {
        return Err(format!("external compatibility checker: {status}").into());
    }
    Ok(())
}
