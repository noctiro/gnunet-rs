//! Repository input fingerprints. Python reference tools compute the same bytes independently.
use crate::{digest, worktree::index_paths};
use std::{
    collections::HashSet,
    error::Error,
    fs,
    path::{Component, Path, PathBuf},
};

pub(crate) const FINGERPRINT_ALGORITHM: &str = "xtask-inputs-v2";

pub(crate) fn fingerprint() -> Result<(String, String), Box<dyn Error>> {
    fingerprint_at(Path::new("."))
}

pub(crate) fn evidence_fingerprint() -> Result<(String, String), Box<dyn Error>> {
    let root = Path::new(".");
    if !index_paths(root, &["--others", "--exclude-standard"])?.is_empty() {
        return Err("evidence requires every nonignored input to be tracked".into());
    }
    fingerprint_at(root)
}

fn fingerprint_at(root: &Path) -> Result<(String, String), Box<dyn Error>> {
    let source = tracked_source_files(root)?;
    let spec = specification_files(root)?;
    if source.is_empty() || spec.is_empty() {
        return Err("source/specification input set is empty".into());
    }
    Ok((digest_files(root, source)?, digest_files(root, spec)?))
}

fn tracked_source_files(root: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let index = index_paths(root, &["--cached", "--stage"])?;
    let mut seen = HashSet::new();
    let mut checked_dirs = HashSet::new();
    let mut files = Vec::new();
    for entry in std::str::from_utf8(&index)?.split_terminator('\0') {
        let (record, name) = entry.split_once('\t').ok_or("invalid Git index entry")?;
        if name.starts_with("spec/") {
            continue;
        }
        let mut record = record.split_ascii_whitespace();
        let mode = record.next();
        let object = record.next();
        let stage = record.next();
        let valid_name = name
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && !part.contains(['\\', ':']));
        if !matches!(mode, Some("100644" | "100755"))
            || object.is_none()
            || stage != Some("0")
            || record.next().is_some()
            || !valid_name
            || !seen.insert(name)
        {
            return Err(format!("invalid tracked source input: {name:?}").into());
        }
        let mut parts = name.split('/').peekable();
        let mut current = root.to_path_buf();
        while let Some(part) = parts.next() {
            current.push(part);
            if parts.peek().is_some()
                && checked_dirs.insert(current.clone())
                && !input_metadata(&current)?.is_dir()
            {
                return Err(format!(
                    "source parent is not a real directory: {}",
                    current.display()
                )
                .into());
            }
        }
        files.push(current);
    }
    Ok(files)
}

/// Exclude the ledger that embeds verification-report hashes; its requirement
/// projection is bound separately to avoid a hash cycle.
pub(crate) fn normative_fingerprint(root: &Path) -> Result<String, Box<dyn Error>> {
    let mut files = specification_files(root)?;
    files.retain(|path| path != &root.join("spec/gnunet/conformance.json"));
    digest_files(root, files)
}

fn specification_files(root: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let spec = root.join("spec");
    if !input_metadata(&spec)?.is_dir() {
        return Err(format!(
            "specification root is not a real directory: {}",
            spec.display()
        )
        .into());
    }
    let mut files = Vec::new();
    collect_files(&spec, &mut files)?;
    Ok(files)
}

fn input_metadata(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "fingerprint input cannot be a reparse point: {}",
                path.display()
            )
            .into());
        }
    }
    Ok(metadata)
}

fn collect_files(path: &Path, output: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = input_metadata(&entry.path())?.file_type();
        if kind.is_symlink() {
            return Err(format!(
                "source/normative fingerprint refuses symbolic link: {}",
                entry.path().display()
            )
            .into());
        }
        if kind.is_dir() {
            if entry.file_name() != "target"
                && entry.file_name() != ".git"
                && entry.file_name() != "__pycache__"
            {
                collect_files(&entry.path(), output)?;
            }
        } else {
            output.push(entry.path());
        }
    }
    Ok(())
}

fn portable_name(root: &Path, path: &Path) -> Result<String, Box<dyn Error>> {
    let mut name = String::new();
    for part in path.strip_prefix(root)?.components() {
        let Component::Normal(part) = part else {
            return Err("expected a relative input path".into());
        };
        if !name.is_empty() {
            name.push('/');
        }
        name.push_str(part.to_str().ok_or("non-UTF8 input path")?);
    }
    Ok(name)
}

fn digest_files(root: &Path, paths: Vec<PathBuf>) -> Result<String, Box<dyn Error>> {
    let mut files = paths
        .into_iter()
        .map(|path| Ok((portable_name(root, &path)?, path)))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    // Compare complete POSIX path bytes, not Path's component order.
    files.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let mut chain = [0; 32];
    for (name, path) in files {
        if !input_metadata(&path)?.is_file() {
            return Err(format!(
                "fingerprint input is not a regular file: {}",
                path.display()
            )
            .into());
        }
        let data = fs::read(path)?;
        chain = digest::sha256(&[
            &chain,
            &(name.len() as u64).to_be_bytes(),
            name.as_bytes(),
            &(data.len() as u64).to_be_bytes(),
            &data,
        ]);
    }
    Ok(digest::hex(chain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn symbolic_normative_inputs_cannot_disappear_from_the_fingerprint()
    -> Result<(), Box<dyn Error>> {
        let root =
            std::env::temp_dir().join(format!("gnunet-normative-links-{}", std::process::id()));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("spec"))?;
        fs::write(root.join("untracked-contract"), b"contract")?;
        std::os::unix::fs::symlink(root.join("untracked-contract"), root.join("spec/contract"))?;
        let rejected = normative_fingerprint(&root).is_err();
        fs::remove_file(root.join("spec/contract"))?;
        fs::write(root.join("spec/contract"), b"first")?;
        let first = normative_fingerprint(&root)?;
        fs::write(root.join("spec/contract"), b"changed")?;
        let changed = normative_fingerprint(&root)?;
        fs::remove_dir_all(&root)?;
        if !rejected || first == changed {
            return Err("normative input escaped freshness checks".into());
        }
        Ok(())
    }

    #[test]
    fn order_is_full_relative_posix_path_bytes() -> Result<(), Box<dyn Error>> {
        // Independent hashlib result for the v2 chain with api.json before api/header.
        const EXPECTED: &str = "0d801e7548ed8b16845fb3b95e3718695fb759431919a7f94c4e7ed2b35907a5";
        let root =
            std::env::temp_dir().join(format!("gnunet-input-byte-order-{}", std::process::id()));
        fs::create_dir_all(root.join("spec/api"))?;
        let dot_file = root.join("spec").join("api.json");
        let nested_file = root.join("spec").join("api").join("header");
        fs::write(&dot_file, b"a")?;
        fs::write(&nested_file, b"b")?;
        let actual = digest_files(&root, vec![nested_file, dot_file])?;
        let normative = normative_fingerprint(&root)?;
        fs::remove_dir_all(&root)?;
        if actual != EXPECTED || normative != EXPECTED {
            return Err("fingerprint differs from the relative POSIX byte contract".into());
        }
        Ok(())
    }
}
