use super::{Authority, Config, Fault, Granted, Receipt};
use crate::Failure;
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType, serialize};
use gnunet_identity::{KEY_LEN, KeyType, SecretKey};
use gnunet_zonemaster::material::{self, Destinations, ExpirationRequest, Input};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::time::Instant;

fn request() -> Result<ExpirationRequest, Fault> {
    request_for(b"host")
}

fn request_for(label: &[u8]) -> Result<ExpirationRequest, Fault> {
    let mut raw = [0x23; KEY_LEN];
    raw[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let zone = SecretKey::new(raw)?;
    let mut bytes = [0; 64];
    let record = RecordData {
        expiration_time: 100,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &[192, 0, 2, 1],
    };
    let size = serialize(&[record], &mut bytes)?;
    material::prepare(
        Input {
            zone: zone.view()?,
            label,
            records: RecordSet::parse(&bytes[..size], 1, 1)?,
            source_expiry: 100,
        },
        10,
        material::Limits::default(),
        |_| false,
        Destinations::PublicOnly,
    )?
    .ok_or(Fault::NotFound)?
    .into_sealing()?
    .request()
}

fn reserve(
    authority: &Authority,
    request: ExpirationRequest,
) -> Result<Granted, Arc<super::Failure>> {
    authority.reserve(
        request,
        &AtomicBool::new(false),
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(5),
    )
}

fn refusal(
    authority: &Authority,
    request: ExpirationRequest,
) -> Result<Arc<super::Failure>, Failure> {
    match reserve(authority, request) {
        Ok(_) => Err("an invalid ledger selection produced a nonce assignment".into()),
        Err(error) => Ok(error),
    }
}

fn canonical_image(ledger: &Path) -> Result<PathBuf, Failure> {
    let mut found = None;
    for entry in fs::read_dir(ledger)? {
        let path = entry?.path();
        if path.extension().is_some_and(|suffix| suffix == "snapshot")
            && found.replace(path).is_some()
        {
            return Err("expected one canonical nonce image".into());
        }
    }
    found.ok_or_else(|| "missing canonical nonce image".into())
}

fn assert_displaced_directory_stays_missing(config: Config, path: &Path) -> Result<(), Failure> {
    let authority = Authority::new(config);
    let original = reserve(&authority, request()?)?;
    let displaced = path.with_extension("displaced");
    fs::rename(path, &displaced)?;

    let error = refusal(&authority, request()?)?;
    assert!(
        !path.exists(),
        "reservation recreated the selected namespace"
    );
    fs::rename(displaced, path)?;
    assert!(Arc::ptr_eq(&error, &refusal(&authority, request()?)?));
    assert_eq!(
        authority.take_latest().map(Receipt::generation),
        Some(original.receipt.generation())
    );
    Ok(())
}

#[test]
fn missing_live_ledger_is_not_recreated() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let path = scratch.path().join("ledger");
    assert_displaced_directory_stays_missing(Config::new(path.clone(), 4)?, &path)
}

#[cfg(feature = "program")]
#[test]
fn missing_live_managed_ancestors_are_not_recreated() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let root = scratch.path().join("managed");
    let ledger = root.join("data").join("ledger");
    assert_displaced_directory_stays_missing(Config::managed(root.clone(), ledger, 4)?, &root)
}

#[test]
fn independently_valid_newer_ledger_cannot_replace_live_namespace() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let ledger = scratch.path().join("ledger");
    let authority = Authority::new(Config::new(ledger.clone(), 4)?);
    let original = reserve(&authority, request()?)?;

    let independent = scratch.path().join("independent");
    let other = Authority::new(Config::new(independent.clone(), 4)?);
    reserve(&other, request()?)?;
    let replacement = reserve(&other, request()?)?;
    assert!(replacement.receipt.generation() > original.receipt.generation());
    drop(other);

    let displaced = scratch.path().join("displaced");
    fs::rename(&ledger, &displaced)?;
    fs::rename(&independent, &ledger)?;
    let image = canonical_image(&ledger)?;
    let before = fs::read(&image)?;
    let error = refusal(&authority, request()?)?;
    assert_eq!(fs::read(image)?, before);

    fs::rename(&ledger, &independent)?;
    fs::rename(displaced, &ledger)?;
    assert!(Arc::ptr_eq(&error, &refusal(&authority, request()?)?));
    Ok(())
}

#[test]
fn older_canonical_image_cannot_roll_back_live_ledger() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let ledger = scratch.path().join("ledger");
    let authority = Authority::new(Config::new(ledger.clone(), 4)?);
    reserve(&authority, request()?)?;
    let image = canonical_image(&ledger)?;
    let older = scratch.path().join("older");
    fs::copy(&image, &older)?;
    let before = fs::read(&older)?;
    let newer = reserve(&authority, request()?)?;
    fs::rename(older, &image)?;

    let error = refusal(&authority, request()?)?;
    assert!(Arc::ptr_eq(&error, &refusal(&authority, request()?)?));
    assert_eq!(fs::read(image)?, before);
    assert_eq!(
        authority.take_latest().map(Receipt::generation),
        Some(newer.receipt.generation())
    );
    Ok(())
}

#[test]
fn divergent_same_generation_cannot_replace_live_image() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let ledger = scratch.path().join("ledger");
    let authority = Authority::new(Config::new(ledger.clone(), 4)?);
    let original = reserve(&authority, request()?)?;
    let canonical = canonical_image(&ledger)?;

    let independent = scratch.path().join("independent");
    let other = Authority::new(Config::new(independent.clone(), 4)?);
    let branch = reserve(&other, request_for(b"other")?)?;
    let divergent = canonical_image(&independent)?;
    let before = fs::read(&divergent)?;
    assert_eq!(branch.receipt.generation(), original.receipt.generation());
    assert_ne!(before, fs::read(&canonical)?);
    fs::rename(divergent, &canonical)?;

    let error = refusal(&authority, request()?)?;
    assert!(Arc::ptr_eq(&error, &refusal(&authority, request()?)?));
    assert_eq!(fs::read(canonical)?, before);
    Ok(())
}

#[test]
fn live_ledger_accepts_newer_cooperating_reservations() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let config = Config::new(scratch.path().join("ledger"), 4)?;
    let authority = Authority::new(config.clone());
    let first = reserve(&authority, request()?)?;
    let cooperating = Authority::new(config);
    let other_key = reserve(&cooperating, request_for(b"other")?)?;
    let peer = reserve(&cooperating, request()?)?;
    let next = reserve(&authority, request()?)?;
    let other_next = reserve(&authority, request_for(b"other")?)?;

    assert_eq!(
        other_key.receipt.generation(),
        first.receipt.generation() + 1
    );
    assert_eq!(
        peer.receipt.generation(),
        other_key.receipt.generation() + 1
    );
    assert_eq!(next.receipt.generation(), peer.receipt.generation() + 1);
    assert_eq!(next.expirations.maximum(), peer.expirations.maximum() + 1);
    assert_eq!(
        other_next.expirations.maximum(),
        other_key.expirations.maximum() + 1
    );
    Ok(())
}

#[test]
fn capacity_refusal_still_remembers_newer_observed_image() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let ledger = scratch.path().join("ledger");
    let config = Config::new(ledger.clone(), 1)?;
    let authority = Authority::new(config.clone());
    let original = reserve(&authority, request()?)?;
    let image = canonical_image(&ledger)?;
    let older = scratch.path().join("older");
    fs::copy(&image, &older)?;
    let peer = reserve(&Authority::new(config), request()?)?;
    assert_eq!(peer.receipt.generation(), original.receipt.generation() + 1);
    let newer_bytes = fs::read(&image)?;

    let capacity = refusal(&authority, request_for(b"other")?)?;
    assert_eq!(capacity.reason(), Fault::Capacity);
    assert!(authority.failure().is_none());
    assert_eq!(fs::read(&image)?, newer_bytes);
    fs::rename(older, image)?;

    let rollback = refusal(&authority, request()?)?;
    assert!(!Arc::ptr_eq(&capacity, &rollback));
    assert!(Arc::ptr_eq(&rollback, &refusal(&authority, request()?)?));
    assert_eq!(
        authority.take_latest().map(Receipt::generation),
        Some(original.receipt.generation())
    );
    Ok(())
}

#[cfg(feature = "program")]
#[test]
fn configured_managed_ledger_preserves_highwater_on_reopen() -> Result<(), Failure> {
    use gnunet_config::Configuration;

    let scratch = gnunet_test_fixtures::private_directory()?;
    let home = scratch.path().join("home");
    let data = home.join("share").join("data");
    let ledger = data.join("gns-publication-rust-v1");
    let mut config = Configuration::default();
    config.set_value(
        b"paths",
        b"GNUNET_HOME",
        Some(home.as_os_str().as_encoded_bytes()),
    )?;
    config.set_value(
        b"paths",
        b"GNUNET_DATA_HOME",
        Some(data.as_os_str().as_encoded_bytes()),
    )?;
    let managed = crate::settings::Settings::read(&config)?.nonce;
    assert!(!home.exists());
    assert!(!data.exists());
    let initial = reserve(&Authority::new(managed), request()?)?;
    assert_eq!(initial.receipt.generation(), 1);
    assert_eq!(initial.receipt.allocations(), 1);

    config.set_value(
        b"zonemaster-rust",
        b"NONCE_DIRECTORY",
        Some(ledger.as_os_str().as_encoded_bytes()),
    )?;
    let explicit = crate::settings::Settings::read(&config)?.nonce;
    let reopened = reserve(&Authority::new(explicit), request()?)?;
    assert_eq!(reopened.receipt.generation(), 2);
    assert_eq!(
        reopened.expirations.maximum(),
        initial.expirations.maximum() + 1
    );
    Ok(())
}

#[cfg(feature = "program")]
#[test]
fn provisioned_custom_data_home_does_not_require_control_of_its_parent() -> Result<(), Failure> {
    use gnunet_config::Configuration;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let scratch = gnunet_test_fixtures::private_directory()?;
    let shared = scratch.path().join("shared");
    let alias = scratch.path().join("var");
    fs::create_dir(&shared)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o775))?;
    fs::create_dir(shared.join("data"))?;
    symlink(&shared, &alias)?;
    let data = alias.join("data");

    let mut config = Configuration::default();
    config.set_value(
        b"paths",
        b"GNUNET_HOME",
        Some(scratch.path().join("home").as_os_str().as_encoded_bytes()),
    )?;
    config.set_value(
        b"paths",
        b"GNUNET_DATA_HOME",
        Some(data.as_os_str().as_encoded_bytes()),
    )?;
    let managed = crate::settings::Settings::read(&config)?.nonce;
    let first = reserve(&Authority::new(managed), request()?)?;
    assert_eq!(first.receipt.generation(), 1);
    Ok(())
}

#[test]
fn explicit_ledger_with_missing_parent_refuses_and_fences() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let parent = scratch.path().join("missing");
    let authority = Authority::new(Config::new(parent.join("ledger"), 4)?);
    let Err(first) = reserve(&authority, request()?) else {
        return Err("reservation returned an assignment without its original parent".into());
    };
    assert!(first.has_original());
    assert!(!parent.exists());
    assert!(authority.take_latest().is_none());

    std::fs::create_dir(&parent)?;
    let Err(later) = reserve(&authority, request()?) else {
        return Err("a fenced authority returned an assignment".into());
    };
    assert!(Arc::ptr_eq(&first, &later));
    Ok(())
}
