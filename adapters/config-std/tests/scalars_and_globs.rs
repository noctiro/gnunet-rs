//! Public scalar conversions and wildcard includes at their final boundaries.

use gnunet_config::{Configuration, Error, parse_size, usize_or};
use std::{
    ffi::OsStr,
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

#[test]
fn native_limits_default_only_when_missing() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Configuration::default();
    config.deserialize(b"[policy]\ncount = 0\nbytes = 2 KiB\n", None)?;
    assert_eq!(
        usize_or(config.get_optional_number(b"policy", b"count")?, 7)?,
        0
    );
    assert_eq!(
        usize_or(config.get_optional_size(b"policy", b"bytes")?, 7)?,
        2048
    );
    config.set_value(b"policy", b"count", None)?;
    assert_eq!(
        usize_or(config.get_optional_number(b"policy", b"count")?, 7)?,
        7
    );
    assert_eq!(usize_or(Some(u64::try_from(usize::MAX)?), 7)?, usize::MAX);
    #[cfg(target_pointer_width = "32")]
    assert!(usize_or(Some(1_u64 << 32), 7).is_err());
    Ok(())
}

#[test]
fn optional_scalars_default_only_on_absence() -> Result<(), Error> {
    let mut config = Configuration::default();
    config.deserialize(
        b"[LIMITS]\nnumber = 12\nsize = 2 KiB\ntime = 3 s\nflag = NO\nempty =\n",
        None,
    )?;
    let section = b"limits";
    assert_eq!(config.get_optional_number(section, b"NUMBER")?, Some(12));
    assert_eq!(config.get_optional_size(section, b"size")?, Some(2048));
    assert_eq!(config.get_optional_time(section, b"time")?, Some(3_000_000));
    assert_eq!(config.get_optional_yesno(section, b"flag")?, Some(false));
    assert!(matches!(
        config.get_optional_number(section, b"empty"),
        Err(Error::InvalidValue)
    ));
    config.set_value(section, b"flag", Some(b"true"))?;
    assert!(matches!(
        config.get_optional_yesno(section, b"flag"),
        Err(Error::InvalidValue)
    ));
    config.set_value(section, b"number", None)?;
    assert_eq!(config.get_optional_number(section, b"number")?, None);
    assert_eq!(config.get_optional_time(section, b"absent")?, None);
    assert!(matches!(
        config.get_number(section, b"number"),
        Err(Error::Missing)
    ));
    Ok(())
}

#[test]
fn decimal_and_binary_sizes_reach_public_configuration_values() -> Result<(), Error> {
    let mut config = Configuration::default();
    for (value, expected) in [
        (b"1GB".as_slice(), 1_000_000_000),
        (b"1TB", 1_000_000_000_000),
        (b"2PB", 2_000_000_000_000_000),
        (b"3EB", 3_000_000_000_000_000_000),
        (b"1TiB", 1 << 40),
        (b"1PiB", 1 << 50),
        (b"1EiB", 1 << 60),
        (b"1TB 2PB 3EB", 3_002_001_000_000_000_000),
        (b"18446744073709551615 KiB", u64::MAX - 1023),
    ] {
        assert_eq!(parse_size(value)?, expected, "{value:?}");
        config.set_value(b"limits", b"size", Some(value))?;
        assert_eq!(config.get_size(b"limits", b"size")?, expected, "{value:?}");
    }
    Ok(())
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "gnunet-config-glob-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        match fs::remove_dir_all(&self.0) {
            Ok(()) | Err(_) => {}
        }
    }
}

#[test]
fn wildcard_includes_can_consume_the_complete_remaining_filename()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = Directory::new()?;
    let fragments = directory.0.join("fragments");
    fs::create_dir(&fragments)?;
    for name in ["test0", "test1", "a", "abc", "a.conf"] {
        fs::write(fragments.join(name), format!("[files]\n{name}=included\n"))?;
    }
    let main = directory.0.join("main.conf");
    for (pattern, expected) in [
        ("test*", ["test0", "test1"].as_slice()),
        ("*", ["a", "a.conf", "abc", "test0", "test1"].as_slice()),
        ("*.conf", ["a.conf"].as_slice()),
        ("a*", ["a", "a.conf", "abc"].as_slice()),
        ("abc*", ["abc"].as_slice()),
        ("a*c", ["abc"].as_slice()),
        ("*b*", ["abc"].as_slice()),
        ("x*", [].as_slice()),
    ] {
        fs::write(&main, format!("@INLINE-MATCHING@ fragments/{pattern}\n"))?;
        let mut config = Configuration::default();
        config.parse(&main)?;
        let included = config
            .loaded_files()
            .iter()
            .skip(1)
            .map(|source| source.filename.file_name().ok_or(Error::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            included,
            expected.iter().map(OsStr::new).collect::<Vec<_>>(),
            "{pattern}",
        );
        assert_eq!(
            config
                .sections()
                .map(|section| section.entries().len())
                .sum::<usize>(),
            expected.len(),
            "{pattern}",
        );
    }
    Ok(())
}
