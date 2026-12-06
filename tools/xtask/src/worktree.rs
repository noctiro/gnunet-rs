//! Git index queries shared by repository checks.
use std::{
    error::Error,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) fn index_paths(root: &Path, args: &[&str]) -> Result<Vec<u8>, Box<dyn Error>> {
    let index = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "--full-name", "-z"])
        .args(args)
        .output()?;
    if !index.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&index.stderr).trim()
        )
        .into());
    }
    if !index.stdout.is_empty() && !index.stdout.ends_with(b"\0") {
        return Err("unterminated Git index entry".into());
    }
    Ok(index.stdout)
}

/// Each independent Cargo workspace owns a tracked lockfile alongside its manifest.
pub(crate) fn workspace_manifests(root: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let entries = index_paths(
        root,
        &["--cached", "--error-unmatch", "--", ":(glob)**/Cargo.lock"],
    )?;
    let mut manifests = Vec::new();
    for name in std::str::from_utf8(&entries)?.split_terminator('\0') {
        let lock = root.join(name);
        let manifest = lock.with_file_name("Cargo.toml");
        for path in [&lock, &manifest] {
            let metadata = path
                .symlink_metadata()
                .map_err(|error| format!("reading workspace input {}: {error}", path.display()))?;
            if !metadata.is_file() {
                return Err(format!("expected regular workspace input: {}", path.display()).into());
            }
        }
        manifests.push(manifest);
    }
    if !manifests.contains(&root.join("Cargo.toml")) {
        return Err("root Cargo.lock is missing from the index".into());
    }
    Ok(manifests)
}
