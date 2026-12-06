//! External protocol inventory checks, separate from C API/helper coverage.
use std::{error::Error, ffi::OsString, path::Path, process::Command};

/// Validate the reviewed discovery inventory.
pub(crate) fn check_external_contracts() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root absent")?;
    let status = Command::new("python3")
        .current_dir(root)
        .args(["-B", "tools/external-contracts/verify.py"])
        .status()?;
    if !status.success() {
        return Err("invalid external protocol inventory; inspect the report above".into());
    }
    Ok(())
}

/// Canonical strict compatibility gate over external contracts. Unknown semantic
/// inventories remain blocking; C internal API/helper coverage is not consulted.
pub(crate) fn check_external_release(
    args: impl IntoIterator<Item = OsString>,
) -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root absent")?;
    let mut command = Command::new("python3");
    command
        .current_dir(root)
        .args(["-B", "tools/external-contracts/release.py"])
        .args(args);
    if !command.status()?.success() {
        return Err("external compatibility release blocked or invalid; inspect external contracts, unknowns and evidence above".into());
    }
    Ok(())
}
