use super::*;

fn package(root: &Path, name: &str, manifest: &str) -> io::Result<PathBuf> {
    let path = root.join(name);
    fs::create_dir_all(path.join("src"))?;
    fs::write(path.join("src/lib.rs"), "")?;
    fs::write(path.join("LICENSE"), format!("License text for {name}\n"))?;
    fs::write(
        path.join("Cargo.toml"),
        format!(
            "[package]\nname = '{name}'\nversion = '1.0.0'\nedition = '2024'\nlicense = 'MIT'\n{manifest}\n"
        ),
    )?;
    Ok(path)
}

#[test]
fn stage_unions_separate_feature_graphs_without_activating_their_combination() -> Result<()> {
    let temp = gnunet_test_fixtures::private_directory()?;
    let root = package(
        temp.path(),
        "product",
        r#"[workspace]
[dependencies]
first = { path = '../first', optional = true }
second = { path = '../second', optional = true }
[features]
left = ['dep:first']
right = ['dep:second', 'first?/extra']
"#,
    )?;
    package(
        temp.path(),
        "first",
        "[dependencies]\ncombined = { path = '../combined', optional = true }\n[features]\nextra = ['dep:combined']",
    )?;
    let second = package(temp.path(), "second", "")?;
    let licenses = second.join("LICENSES");
    fs::create_dir(&licenses)?;
    fs::rename(second.join("LICENSE"), licenses.join("MIT.txt"))?;
    fs::write(licenses.join("Apache-2.0.txt"), "Apache terms for second\n")?;
    fs::write(licenses.join("README.txt"), "Not license text")?;
    fs::write(licenses.join("OR.txt"), "Not license text")?;
    let manifest = second.join("Cargo.toml");
    fs::write(
        &manifest,
        fs::read_to_string(&manifest)?.replace("'MIT'", "'MIT OR Apache-2.0'"),
    )?;
    package(temp.path(), "combined", "")?;
    fs::write(root.join("NOTICE.md"), "Product notices\n")?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    cargo_output(
        Command::new(&cargo)
            .current_dir(&root)
            .args(["generate-lockfile", "--offline"]),
    )?;
    let staged = |dir: &str, features: &[&str]| -> Result<String> {
        let output = temp.path().join(dir);
        let selections: Vec<_> = features
            .iter()
            .map(|names| PackageSelection::new("product", Features::Only(names)))
            .collect();
        stage(
            &root,
            &cargo,
            ["x86_64-unknown-linux-gnu"],
            &selections,
            &output,
        )?;
        Ok(fs::read_to_string(output.join(BUNDLE))?)
    };
    let isolated = staged("isolated", &["left", "right"])?;
    let unified = staged("unified", &["left,right"])?;
    for bundle in [&isolated, &unified] {
        assert_eq!(bundle.matches("Apache terms for second\n").count(), 1);
        assert!(!bundle.contains("Not license text"));
    }
    for (name, in_isolated, in_unified) in [("first", 1, 1), ("second", 1, 1), ("combined", 0, 1)] {
        let text = format!("License text for {name}\n");
        if isolated.matches(&text).count() != in_isolated
            || unified.matches(&text).count() != in_unified
        {
            return Err(format!("incorrect staged license count for {name}").into());
        }
    }
    Ok(())
}

#[test]
fn attribution_requires_a_complete_license_source() -> Result<()> {
    let temp = gnunet_test_fixtures::private_directory()?;
    let root = temp.path();
    let notice = root.join("NOTICE");
    fs::write(&notice, "attribution")?;
    let key = ("objc2".to_owned(), "0.6.5".to_owned());
    let upstream = || upstream_notice(root, &key, root);
    let collect = || notice_files(root, None, Some("MIT"), upstream);
    assert!(collect().is_err());
    fs::write(
        root.join(".cargo_vcs_info.json"),
        r#"{"git":{"sha1":"d7d2fa23ceaa5e6096c923b081040e5d81b3b9df"}}"#,
    )?;
    let fallback = upstream()?;
    fs::create_dir_all(root.join("tools/xtask/licenses"))?;
    fs::write(&fallback, "")?;
    assert!(collect().is_err());
    fs::write(&fallback, "terms")?;
    assert_eq!(collect()?, BTreeSet::from([notice, fallback]));
    let licenses = root.join("LICENSES");
    fs::write(&licenses, "not a directory")?;
    assert!(collect().is_err());
    #[cfg(unix)]
    {
        fs::remove_file(&licenses)?;
        std::os::unix::fs::symlink("missing", &licenses)?;
        assert!(collect().is_err());
    }
    Ok(())
}

fn no_upstream() -> Result<PathBuf> {
    Err("no upstream license".into())
}

#[test]
fn notices_require_regular_text_and_deduplicate_explicit_paths() -> Result<()> {
    let temp = gnunet_test_fixtures::private_directory()?;
    let root = temp.path();
    let licenses = root.join("LICENSES");
    fs::create_dir_all(licenses.join("nested"))?;
    fs::write(licenses.join("nested/MIT.txt"), "nested")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("nested/MIT.txt", licenses.join("MIT.txt"))?;
    assert!(notice_files(root, None, Some("MIT"), no_upstream).is_err());
    fs::write(root.join("LICENSE"), "terms")?;
    assert_eq!(
        notice_files(root, Some("LICENSE"), None, no_upstream)?,
        BTreeSet::from([root.join("LICENSE")])
    );
    assert!(notice_files(root, Some("absent"), None, no_upstream).is_err());
    fs::write(root.join("LICENSE"), "")?;
    assert!(notice_files(root, None, None, no_upstream).is_err());
    Ok(())
}

#[test]
fn directory_licenses_require_every_alternative_and_exception() -> Result<()> {
    let temp = gnunet_test_fixtures::private_directory()?;
    let root = temp.path();
    let licenses = root.join("LICENSES");
    fs::create_dir(&licenses)?;
    fs::write(root.join("NOTICE"), "attribution")?;
    fs::write(licenses.join("MIT.txt"), "MIT")?;
    let collect = |expression| notice_files(root, None, Some(expression), no_upstream);
    for expression in ["MIT AND Apache-2.0", "MIT OR Apache-2.0", "MIT/Apache-2.0"] {
        assert!(
            collect(expression).is_err_and(|error| error.to_string().contains("Apache-2.0.txt"))
        );
    }
    fs::write(licenses.join("Apache-2.0.txt"), "Apache")?;
    let compound = "(MIT OR Apache-2.0 WITH LLVM-exception) AND MIT";
    assert!(collect(compound).is_err());
    fs::write(licenses.join("LLVM-exception.txt"), "")?;
    assert!(collect(compound).is_err());
    fs::write(licenses.join("LLVM-exception.txt"), "exception")?;
    assert_eq!(collect(compound)?.len(), 4);
    for invalid in [
        "",
        "MIT OR",
        "(MIT",
        "MIT MIT",
        "WITH MIT",
        "MIT WITH (MIT)",
        "MIT/../MIT",
    ] {
        assert!(collect(invalid).is_err());
    }
    Ok(())
}
