use super::{Configuration, Directory, Error, Limits, Result, fs};

#[test]
fn section_update_accepts_a_full_length_destination_name() -> Result<()> {
    let dir = Directory::new()?;
    let main = dir.put(&"c".repeat(255), b"[nat]\nA = old\n")?;
    let mut proposal = Configuration::default();
    proposal.set_value(b"nat", b"A", Some(b"new"))?;
    assert!(proposal.update_section_in_file(b"nat", &main)?);
    assert_eq!(fs::read(&main)?, b"[nat]\nA = new\n");
    assert_eq!(fs::read_dir(&dir.0)?.count(), 1);
    Ok(())
}

#[test]
fn section_update_preserves_edits_and_include_ownership() -> Result<()> {
    let dir = Directory::new()?;
    let included = dir.put(
        "includes.conf",
        b"[NAT]\nINHERITED = old\n[other]\nkeep = separate\n",
    )?;
    let secrets = dir.put("secrets.conf", b"[private]\nTOKEN = separate\n")?;
    let main = dir.put("main.conf", b"[arm]\nCONFIG = custom.conf\n")?;
    let mut snapshot = dir.cfg()?;
    snapshot.parse(&main)?;
    let mut proposal = snapshot.fresh()?;
    proposal.deserialize(
        b"[nat]\nlocal = NO\nINHERITED = \" new \"\n[arm]\nCONFIG = ignored\n",
        None,
    )?;
    let latest = b"# later edit\n[arm]\nCONFIG = edited.conf\n@inline@ includes.conf\n@inline-secret@ private secrets.conf\n[NAT]\nLOCAL = YES";
    fs::write(&main, latest)?;
    assert!(proposal.update_section_in_file(b"nat", &main)?);
    let written = fs::read(&main)?;
    assert!(written.starts_with(&latest[..latest.len() - b"LOCAL = YES".len()]));
    let mut merged = dir.cfg()?;
    merged.parse(&main)?;
    assert_eq!(merged.get(b"NAT", b"LOCAL"), Some(b"NO".as_slice()));
    assert_eq!(merged.get(b"NAT", b"INHERITED"), Some(b" new ".as_slice()));
    assert_eq!(
        merged.get(b"arm", b"CONFIG"),
        Some(b"edited.conf".as_slice())
    );
    assert!(
        !written
            .windows(b"separate".len())
            .any(|bytes| bytes == b"separate")
    );
    assert_eq!(
        fs::read(&included)?,
        b"[NAT]\nINHERITED = old\n[other]\nkeep = separate\n"
    );
    assert_eq!(fs::read(&secrets)?, b"[private]\nTOKEN = separate\n");
    assert!(!proposal.update_section_in_file(b"nat", &main)?);
    proposal.set_value(b"private", b"TOKEN", Some(b"do not publish"))?;
    assert!(proposal.update_section_in_file(b"private", &main).is_err());
    assert_eq!(fs::read(&main)?, written);
    proposal.set_value(b"nat", b"local", Some(b"line\nbreak"))?;
    assert!(proposal.update_section_in_file(b"nat", &main).is_err());
    assert_eq!(fs::read(&main)?, written);
    fs::write(&main, b"malformed configuration\n")?;
    assert!(proposal.update_section_in_file(b"nat", &main).is_err());
    assert_eq!(fs::read(&main)?, b"malformed configuration\n");
    Ok(())
}

#[test]
fn section_update_cannot_publish_a_file_beyond_its_load_limits() -> Result<()> {
    let dir = Directory::new()?;
    let original = b"[nat]\nA = first\n@inline@ other.conf\n";
    let included = b"# consumes the remaining file budget\n";
    let main = dir.put("main.conf", original)?;
    dir.put("other.conf", included)?;
    for limits in [
        Limits {
            max_loaded_bytes: original.len() + included.len(),
            ..Limits::default()
        },
        Limits {
            max_entries: 1,
            ..Limits::default()
        },
    ] {
        let mut proposed = Configuration::new(limits);
        proposed.set_value(b"nat", b"B", Some(b"second"))?;
        assert!(matches!(
            proposed.update_section_in_file(b"nat", &main),
            Err(Error::Capacity)
        ));
        assert_eq!(fs::read(&main)?, original);
    }
    Ok(())
}

#[test]
fn replacing_an_unterminated_line_fits_the_exact_input_budget() -> Result<()> {
    let dir = Directory::new()?;
    let original = b"[nat]\nA = old";
    let main = dir.put("main.conf", original)?;
    let mut proposed = Configuration::new(Limits {
        max_input_bytes: original.len(),
        ..Limits::default()
    });
    proposed.set_value(b"nat", b"A", Some(b"new"))?;
    assert!(proposed.update_section_in_file(b"nat", &main)?);
    assert_eq!(fs::read(&main)?, b"[nat]\nA = new");
    Ok(())
}

#[test]
fn section_update_retains_local_line_endings_and_mode() -> Result<()> {
    let dir = Directory::new()?;
    let main = dir.put("main.conf", b"[NAT]\r\nA = old\r\nB = old")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&main, fs::Permissions::from_mode(0o640))?;
    }
    let mut proposed = Configuration::default();
    proposed.deserialize(b"[NAT]\nA = one\nB = two\n", None)?;
    assert!(proposed.update_section_in_file(b"NAT", &main)?);
    assert_eq!(fs::read(&main)?, b"[NAT]\r\nA = one\r\nB = two");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&main)?.permissions().mode() & 0o777, 0o640);
    }
    proposed.set_value(b"NAT", b"NEW", Some(b"added"))?;
    assert!(proposed.update_section_in_file(b"NAT", &main)?);
    assert_eq!(
        fs::read(&main)?,
        b"[NAT]\r\nA = one\r\nB = two\r\n[NAT]\r\nNEW = added\r\n"
    );
    Ok(())
}
