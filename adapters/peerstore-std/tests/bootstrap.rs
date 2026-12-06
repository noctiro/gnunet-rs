//! Included-HELLO verification and bootstrap against the configured storage.
use gnunet_eddsa::{EddsaPrivateKey, EddsaSignature};
use gnunet_hello::{AbsoluteTime, HelloBuilder, Limits, SignatureProfile};
use gnunet_peerstore::{Filter, Storage};
use gnunet_peerstore_host::{
    backend::{Location, Store},
    bootstrap::{Directory, Event, Failure, Import, SkipReason, StoreOutcome},
};
use gnunet_types::Error;
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::{fs, path::PathBuf};

struct Temporary(PathBuf);
impl Temporary {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut id = [0; 16];
        gnunet_native::entropy::fill(&mut id)?;
        let base = fs::canonicalize(std::env::temp_dir())?;
        let name = format!("gnunet-bootstrap-{:032x}", u128::from_le_bytes(id));
        gnunet_native::filesystem::Directory::open(&base)?
            .create_private_directory(std::ffi::OsStr::new(&name))?;
        let root = base.join(name);
        Ok(Self(root))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn url(expiry: u64, invalid: bool) -> Result<Vec<u8>, Error> {
    let key = EddsaPrivateKey::from_seed([73; 32]);
    let mut scratch = [0; 1024];
    let mut builder = HelloBuilder::new(
        &mut scratch,
        Limits {
            maximum_input_bytes: 65535,
            maximum_address_bytes: 1024,
            maximum_addresses: 8,
        },
    );
    builder.add_address(b"tcp://192.0.2.73:2086")?;
    let expiry = AbsoluteTime::from_micros(expiry);
    let hello = if invalid {
        builder.with_signature(
            key.public_key(),
            EddsaSignature::from_bytes([0; 64]),
            expiry,
        )
    } else {
        builder.sign(&key, expiry, SignatureProfile::Gnunet029)?
    };
    let mut bytes = vec![0; hello.url_len()?];
    let length = hello.write_url(&mut bytes)?.len();
    bytes.truncate(length);
    Ok(bytes)
}

#[test]
fn shared_import_checks_original_urls_before_durable_multiple_store()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Temporary::new()?;
    let files = root.0.join("hellos");
    fs::create_dir(&files)?;
    fs::write(files.join("valid"), url(900, false)?)?;
    fs::write(files.join("signature"), url(900, true)?)?;
    fs::write(files.join("expired"), url(99, false)?)?;
    fs::write(files.join("oversized"), vec![b'x'; 65536])?;
    let directory = Directory::new(files, 4)?;
    let locations = [
        Location::Wal(root.0.join("wal")),
        #[cfg(feature = "sqlite")]
        Location::Sqlite(root.0.join("peers.db")),
    ];
    for location in &locations {
        check_bootstrap(&directory, location)?;
    }
    Ok(())
}

fn check_bootstrap(
    directory: &Directory,
    backing: &Location,
) -> Result<(), Box<dyn std::error::Error>> {
    let now = AbsoluteTime::from_micros(100);
    let mut refusals = Vec::new();
    let mut stored = None;
    {
        let mut store = Store::open(backing, Default::default())?;
        for event in Import::open(Some(directory), SignatureProfile::Gnunet029, now)? {
            match event? {
                Event::Included(included) => {
                    assert!(stored.is_none(), "invalid files reached storage");
                    let record = included.record();
                    assert_eq!(record.subsystem, Some(HELLO_SUBSYSTEM));
                    assert_eq!(record.key, Some(HELLO_KEY));
                    assert_eq!(record.expiry, 900);
                    assert_eq!(store.import_hello(&included)?, StoreOutcome::Stored);
                    assert_eq!(store.sequence(), 1);
                    stored = Some((record.peer, record.value.to_vec()));
                }
                Event::Skipped { reason, .. } => refusals.push(reason),
            }
        }
        assert_eq!(store.records(), 1);
    }
    assert_eq!(refusals.len(), 3);
    assert!(refusals.contains(&SkipReason::Oversized));
    assert!(refusals.contains(&SkipReason::Invalid(Error::Authentication)));
    assert!(refusals.contains(&SkipReason::Invalid(Error::Timeout)));
    let (peer, value) = stored.ok_or("valid URL was not stored")?;
    let mut store = Store::open(backing, Default::default())?;
    let filter = Filter {
        peer: Some(peer),
        subsystem: Some(HELLO_SUBSYSTEM),
        key: Some(HELLO_KEY),
    };
    let row = store
        .next(filter, 0)?
        .ok_or("durable bootstrap record missing")?;
    assert_eq!(row.record.value, value);
    assert_eq!(row.record.expiry, 900);
    assert!(store.next(filter, row.sequence)?.is_none());
    let sequence = store.sequence();
    for event in Import::open(Some(directory), SignatureProfile::Gnunet029, now)? {
        if let Event::Included(included) = event? {
            assert_eq!(store.import_hello(&included)?, StoreOutcome::AlreadyPresent);
        }
    }
    assert_eq!(store.records(), 1);
    assert_eq!(
        store.sequence(),
        sequence,
        "restart import appended a duplicate"
    );
    // Official MULTIPLE remains an append even for an exact duplicate.
    assert_eq!(
        store.store(
            gnunet_peerstore::Record {
                peer,
                expiry: 900,
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
                value: &value,
            },
            false
        )?,
        sequence + 1
    );
    assert_eq!(store.records(), 2);
    Ok(())
}

#[test]
fn import_limits_apply_to_the_complete_file_and_to_decoded_addresses()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Temporary::new()?;
    let original = url(900, false)?;
    let maximum = usize::from(u16::MAX);
    let mut padded = original.clone();
    padded.push(0);
    padded.resize(maximum, b'!');
    fs::write(root.0.join("exact"), &padded)?;
    padded.push(b'!');
    fs::write(root.0.join("oversized"), &padded)?;

    let bare = original
        .split(|byte| *byte == b'?')
        .next()
        .ok_or("missing HELLO metadata")?;
    let mut many_addresses = bare.to_vec();
    for index in 0..8192 {
        use std::io::Write as _;
        let sep = if index == 0 { '?' } else { '&' };
        write!(many_addresses, "{sep}x={index}")?;
    }
    assert!(many_addresses.len() < maximum);
    fs::write(root.0.join("address-budget"), many_addresses)?;

    let directory = Directory::new(root.0.clone(), 3)?;
    let mut import = Import::open(
        Some(&directory),
        SignatureProfile::Gnunet029,
        AbsoluteTime::from_micros(100),
    )?;
    let mut included = 0;
    let mut oversized = 0;
    let mut over_budget = 0;
    for event in import.by_ref() {
        match event? {
            Event::Included(value) => {
                assert!(value.path().ends_with("exact"));
                let expiry = gnunet_hello::message_expiration(value.record().value)?;
                assert_eq!(expiry.as_micros(), 900);
                included += 1;
            }
            Event::Skipped {
                path,
                reason: SkipReason::Oversized,
            } => {
                assert!(path.ends_with("oversized"));
                oversized += 1;
            }
            Event::Skipped { path, reason } => {
                assert!(path.ends_with("address-budget"));
                assert_eq!(reason, SkipReason::Invalid(Error::Capacity));
                over_budget += 1;
            }
        }
    }
    assert_eq!((included, oversized, over_budget), (1, 1, 1));
    assert!(import.next().is_none());
    Ok(())
}

#[test]
fn optional_configuration_and_traversal_are_finite() -> Result<(), Box<dyn std::error::Error>> {
    let root = Temporary::new()?;
    let resources = root.0.join("sdk-resources");
    let mut config = gnunet_config::Configuration::default();
    assert!(Directory::configured(&config)?.is_none());
    config.set_value(b"peerstore", b"USE_INCLUDED_HELLOS", Some(b"YES"))?;
    config.set_value(
        b"PATHS",
        b"GNUNET_DATADIR",
        Some(
            resources
                .to_str()
                .ok_or("resource path is not UTF-8")?
                .as_bytes(),
        ),
    )?;
    config.set_value(b"PATHS", b"DATADIR", Some(b"/other-installation"))?;
    let selected = Directory::configured(&config)?.ok_or("enabled resources missing")?;
    assert_eq!(selected.path(), resources.join("hellos"));
    assert_eq!(selected.maximum_entries(), 1024);
    fs::create_dir(root.0.join("non-file-one"))?;
    fs::create_dir(root.0.join("non-file-two"))?;
    let selected = Directory::new(root.0.clone(), 1)?;
    let mut import = Import::open(
        Some(&selected),
        SignatureProfile::Gnunet029,
        AbsoluteTime::UNIX_EPOCH,
    )?;
    assert!(matches!(
        import.next(),
        Some(Err(Failure::Protocol(Error::Capacity)))
    ));
    assert!(import.next().is_none());
    assert!(
        Import::open(None, SignatureProfile::Gnunet029, AbsoluteTime::UNIX_EPOCH)?
            .next()
            .is_none()
    );
    Ok(())
}
