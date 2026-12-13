//! Preserve source notices and the licenses of a selected release graph.
#[cfg(test)]
mod tests;

use crate::cargo_selection::{Features, PackageSelection};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
type PackageKey = (String, String);
const BUNDLE: &str = "THIRD_PARTY_LICENSES.txt";

#[derive(Clone, Copy)]
pub(crate) enum Product {
    NodeSdk,
    DnsApp,
}

impl Product {
    const fn selections(self) -> &'static [PackageSelection<'static>] {
        const SDK: &[PackageSelection<'static>] =
            &[PackageSelection::new("gnunet-node-sdk", Features::Default)];
        const DNS_APP: &[PackageSelection<'static>] = &[
            PackageSelection::new("gnunet-service-dns", Features::Only("macos-dns-proxy")),
            PackageSelection::new("gnunet-service-dns", Features::Only("macos-dns-control")),
        ];
        match self {
            Self::NodeSdk => SDK,
            Self::DnsApp => DNS_APP,
        }
    }
}

pub(crate) fn run(
    root: &Path,
    product: Product,
    mut args: impl Iterator<Item = OsString>,
) -> Result<()> {
    let mut output = None;
    let mut targets = Vec::new();
    while let Some(option) = args.next() {
        let value = args.next().ok_or("missing license staging option value")?;
        match option.to_str() {
            Some("--output") if output.is_none() => output = Some(PathBuf::from(value)),
            Some("--target") => {
                let target = value
                    .into_string()
                    .map_err(|_| "expected a UTF-8 Rust target")?;
                if target.is_empty()
                    || !target
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
                {
                    return Err("expected a Rust target triple".into());
                }
                targets.push(target);
            }
            _ => {
                return Err(
                    "expected --output PATH and one or more --target TRIPLE options".into(),
                );
            }
        }
    }
    match (product, targets.as_slice()) {
        (Product::NodeSdk, []) => {
            return Err("stage-sdk-licenses requires at least one Rust target".into());
        }
        (Product::NodeSdk, _) => {}
        (Product::DnsApp, [target])
            if matches!(
                target.as_str(),
                "x86_64-apple-darwin" | "aarch64-apple-darwin"
            ) => {}
        (Product::DnsApp, _) => {
            return Err(
                "stage-dns-app-licenses requires one x86_64 or arm64 macOS Rust target".into(),
            );
        }
    }
    let output = output.ok_or("license staging requires --output")?;
    targets.sort_unstable();
    targets.dedup();
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    stage(
        root,
        &cargo,
        targets.iter().map(String::as_str),
        product.selections(),
        &output,
    )
}

pub(crate) fn stage<'a>(
    root: &Path,
    cargo: &OsStr,
    targets: impl IntoIterator<Item = &'a str>,
    selections: &[PackageSelection<'_>],
    output: &Path,
) -> Result<()> {
    let mut packages = BTreeMap::new();
    for target in targets {
        collect(root, cargo, target, selections, &mut packages)?;
    }
    let sources = source_notices(root)?;
    fs::create_dir_all(output)?;
    let mut bundle = create(&output.join(BUNDLE))?;
    writeln!(
        bundle,
        "Third-party notices. See NOTICE.md for source attribution."
    )?;
    for name in sources {
        let file = output.join(&name);
        fs::create_dir_all(file.parent().ok_or("notice parent missing")?)?;
        let source = root.join(&name);
        io::copy(&mut File::open(&source)?, &mut create(&file)?)?;
        if !matches!(name.as_str(), "LICENSE" | "NOTICE.md") {
            writeln!(bundle, "\n--- {name} ---")?;
            io::copy(&mut File::open(source)?, &mut bundle)?;
            writeln!(bundle)?;
        }
    }
    writeln!(bundle, "\nCargo runtime dependencies")?;
    for ((name, version), package) in packages {
        writeln!(
            bundle,
            "\n=== {name} {version} | {} | {} ===",
            package.expression,
            package.targets.into_iter().collect::<Vec<_>>().join(", ")
        )?;
        for file in package.files {
            writeln!(
                bundle,
                "\n--- {} ---",
                file.file_name()
                    .ok_or("license filename missing")?
                    .display()
            )?;
            io::copy(&mut File::open(file)?, &mut bundle)?;
            writeln!(bundle)?;
        }
    }
    Ok(())
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn source_notices(root: &Path) -> Result<BTreeSet<String>> {
    let notice = fs::read_to_string(root.join("NOTICE.md"))?;
    let mut files = BTreeSet::from(["LICENSE".to_owned(), "NOTICE.md".to_owned()]);
    for link in notice.split("](").skip(1) {
        let (name, _) = link.split_once(')').ok_or("unterminated NOTICE.md link")?;
        if !name.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        }) {
            return Err(format!("expected a local relative notice path: {name}").into());
        }
        files.insert(name.into());
    }
    Ok(files)
}

struct Package {
    expression: String,
    files: BTreeSet<PathBuf>,
    targets: BTreeSet<String>,
}

fn collect(
    root: &Path,
    cargo: &OsStr,
    target: &str,
    selections: &[PackageSelection<'_>],
    packages: &mut BTreeMap<PackageKey, Package>,
) -> Result<()> {
    // Cargo tree applies package, feature, edge and target selection. Metadata
    // supplies the selected packages' original source paths and license fields.
    let mut keys = BTreeSet::new();
    for selection in selections {
        let tree = cargo_output(
            Command::new(cargo)
                .current_dir(root)
                .args([
                    "tree",
                    "--locked",
                    "--color",
                    "never",
                    "--target",
                    target,
                    "--edges",
                    "normal,no-proc-macro",
                    "--prefix",
                    "none",
                    "--format",
                    "{p}",
                ])
                .args(selection.args()),
        )?;
        let tree = String::from_utf8(tree)?;
        let mut rows = tree
            .lines()
            .map(|line| -> Result<PackageKey> {
                let mut fields = line.split_whitespace();
                let name = fields.next().ok_or("missing Cargo package name")?;
                let version = fields
                    .next()
                    .and_then(|value| value.strip_prefix('v'))
                    .ok_or_else(|| format!("missing Cargo package version: {line}"))?;
                Ok((name.to_owned(), version.to_owned()))
            })
            .peekable();
        if rows.peek().is_none() {
            return Err(format!("no runtime graph for {selection:?} on {target}").into());
        }
        for row in rows {
            keys.insert(row?);
        }
    }
    if keys.is_empty() {
        return Err(format!("no Cargo package selection for {target}").into());
    }
    let metadata = cargo_output(Command::new(cargo).current_dir(root).args([
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--all-features",
        "--filter-platform",
        target,
    ]))?;
    let metadata: Value = serde_json::from_slice(&metadata)?;
    let rows = metadata["packages"]
        .as_array()
        .ok_or("Cargo metadata packages missing")?;
    let workspace = metadata["workspace_members"]
        .as_array()
        .ok_or("Cargo metadata workspace members missing")?
        .iter()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    let mut selected = BTreeMap::new();
    for row in rows {
        let key = (
            field(row, "name")?.to_owned(),
            field(row, "version")?.to_owned(),
        );
        if keys.contains(&key) && selected.insert(key, row).is_some() {
            return Err("multiple Cargo sources match a selected dependency".into());
        }
    }
    for key in keys {
        let row = selected
            .get(&key)
            .ok_or_else(|| format!("missing Cargo metadata for {} {}", key.0, key.1))?;
        if workspace.contains(field(row, "id")?) {
            continue;
        }
        if let Some(package) = packages.get_mut(&key) {
            package.targets.insert(target.into());
            continue;
        }
        let directory = Path::new(field(row, "manifest_path")?)
            .parent()
            .ok_or("Cargo package directory missing")?;
        let expression = row["license"].as_str();
        let files = notice_files(directory, row["license_file"].as_str(), expression, || {
            upstream_notice(root, &key, directory)
        })
        .map_err(|error| {
            format!(
                "{} {} ({}): {error}",
                key.0,
                key.1,
                expression.unwrap_or("license-file")
            )
        })?;
        packages.insert(
            key,
            Package {
                expression: expression.unwrap_or("see the upstream license file").into(),
                files,
                targets: BTreeSet::from([target.into()]),
            },
        );
    }
    Ok(())
}

fn notice_files(
    directory: &Path,
    explicit: Option<&str>,
    expression: Option<&str>,
    upstream: impl FnOnce() -> Result<PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    let mut licenses = None;
    let mut has_license = explicit.is_some();
    if let Some(file) = explicit {
        files.insert(directory.join(file));
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_file()
            && let Some(notice) = notice_kind(&entry.file_name())
        {
            has_license |= matches!(notice, Notice::License);
            files.insert(entry.path());
        } else if entry.file_name() == "LICENSES" {
            licenses = Some((entry.path(), kind));
        }
    }
    if !has_license {
        if let Some((directory, kind)) = licenses {
            if !kind.is_dir() {
                return Err(format!("expected license directory: {}", directory.display()).into());
            }
            let expression = expression.ok_or("missing license expression for LICENSES")?;
            for id in declared_texts(expression)? {
                files.insert(directory.join(format!("{id}.txt")));
            }
        } else {
            files.insert(upstream()?);
        }
    }
    for path in &files {
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(format!("expected nonempty license text: {}", path.display()).into());
        }
    }
    Ok(files)
}

fn declared_texts(expression: &str) -> io::Result<BTreeSet<&str>> {
    enum Expect {
        License,
        Exception,
        AfterLicense,
        AfterTerm,
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported LICENSES expression",
        )
    };
    let mut rest = expression.trim_ascii_start();
    let mut expect = Expect::License;
    let mut depth = 0_usize;
    let mut texts = BTreeSet::new();
    while !rest.is_empty() {
        let size = rest
            .find(|character: char| {
                character.is_ascii_whitespace() || matches!(character, '(' | ')' | '/')
            })
            .unwrap_or(rest.len())
            .max(1);
        let (token, tail) = rest.split_at(size);
        rest = tail.trim_ascii_start();
        expect = match token {
            "(" if matches!(expect, Expect::License) => {
                depth += 1;
                Expect::License
            }
            "WITH" if matches!(expect, Expect::AfterLicense) => Expect::Exception,
            ")" | "OR" | "AND" | "/"
                if matches!(expect, Expect::AfterLicense | Expect::AfterTerm) =>
            {
                if token == ")" {
                    depth = depth.checked_sub(1).ok_or_else(invalid)?;
                    Expect::AfterTerm
                } else {
                    Expect::License
                }
            }
            "WITH" | "AND" | "OR" => return Err(invalid()),
            id if matches!(expect, Expect::License | Expect::Exception) => {
                let license = matches!(expect, Expect::License);
                let id = if license {
                    id.strip_suffix('+').unwrap_or(id)
                } else {
                    id
                };
                if !id.starts_with(|character: char| character.is_ascii_alphanumeric())
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                {
                    return Err(invalid());
                }
                texts.insert(id);
                if license {
                    Expect::AfterLicense
                } else {
                    Expect::AfterTerm
                }
            }
            _ => return Err(invalid()),
        };
    }
    if depth != 0 || !matches!(expect, Expect::AfterLicense | Expect::AfterTerm) {
        return Err(invalid());
    }
    Ok(texts)
}

enum Notice {
    License,
    Attribution,
}

fn notice_kind(name: &OsStr) -> Option<Notice> {
    let name = name.to_str()?.to_ascii_lowercase();
    let stem = name.split(['-', '_', '.']).next().unwrap_or("");
    match stem {
        "license" | "licence" | "copying" | "unlicense" => Some(Notice::License),
        "copyright" | "notice" => Some(Notice::Attribution),
        _ => None,
    }
}

fn cargo_output(command: &mut Command) -> Result<Vec<u8>> {
    let output = command.stderr(Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err(format!("Cargo license discovery failed with {}", output.status).into());
    }
    Ok(output.stdout)
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    Ok(row[key]
        .as_str()
        .ok_or_else(|| format!("Cargo metadata {key} is missing"))?)
}

fn upstream_notice(root: &Path, key: &PackageKey, directory: &Path) -> Result<PathBuf> {
    let vcs = fs::read(directory.join(".cargo_vcs_info.json"))
        .ok()
        .and_then(|data| serde_json::from_slice::<Value>(&data).ok());
    let revision = vcs.as_ref().and_then(|info| info["git"]["sha1"].as_str());
    let file = match (key.0.as_str(), revision) {
        (
            "jpxl-bitstream" | "jpxl-core" | "jpxl-decode" | "jpxl-entropy",
            Some("1e2004aa0672259279cc24a52d4b8e264f675b77"),
        ) => "JPXL-MIT.txt",
        ("block2", Some("b4167b582b2f75f9a1be75495c41b765344fd03c"))
        | ("objc2", Some("d7d2fa23ceaa5e6096c923b081040e5d81b3b9df"))
        | ("objc2-encode", Some("8d214f5477365ffcbcbb7de058c86ed9a518efb7"))
        | ("objc2-foundation", Some("7b1abfd750a2cacaea71d6a56ecfb83cb7de560b")) => "objc2-MIT.md",
        _ => return Err(format!("upstream license text missing for {} {}", key.0, key.1).into()),
    };
    Ok(root.join("tools/xtask/licenses").join(file))
}
