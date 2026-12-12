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
    package(temp.path(), "second", "")?;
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
