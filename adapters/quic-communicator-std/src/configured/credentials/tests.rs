//! Configured TLS reload and each profile's behavior with a missing credential.
use super::*;
use std::io::Write;

fn pair(directory: &Path) -> Pair {
    Pair {
        key: directory.join("key"),
        certificate: directory.join("certificate"),
    }
}

#[test]
fn created_pair_reloads_without_replacing_private_material() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let pair = pair(scratch.path());
    let created = prepare(Profile::Raw, Some(&pair))?;
    assert!(created.directory_sync[0].is_some());
    let directory = Directory::open(scratch.path())?;
    let original = directory.open_file("key".as_ref())?;
    validate_private_file(&original)?;
    let before = read_key(&pair.key)?;
    let loaded = prepare(Profile::Http3, Some(&pair))?;
    assert_eq!(loaded.directory_sync, [None, None]);
    assert!(directory.same_file("key".as_ref(), &original)?);
    assert!(before.as_slice() == read_key(&pair.key)?.as_slice());
    Ok(())
}

#[test]
fn raw_quic_refuses_a_partial_pair() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let pair = pair(scratch.path());
    let directory = Directory::open(scratch.path())?;
    let original = directory.create_private_file("key".as_ref())?;
    assert!(prepare(Profile::Raw, Some(&pair)).is_err());
    assert!(directory.same_file("key".as_ref(), &original)?);
    assert!(!present(&pair.certificate)?);
    Ok(())
}

#[test]
fn http3_recovers_either_missing_file_without_rotating_a_complete_pair() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let pair = pair(scratch.path());
    for missing in [&pair.key, &pair.certificate] {
        let created = prepare(Profile::Http3, Some(&pair))?;
        assert!(
            created
                .directory_sync
                .into_iter()
                .all(|entry| entry.is_some())
        );
        let key = read_key(&pair.key)?;
        assert!(key.starts_with(b"-----BEGIN PRIVATE KEY-----"));
        let certificate =
            CredentialFile::open(&pair.certificate, TRANSPORT_CERTIFICATE_BYTES)?.read()?;
        assert!(certificate.starts_with(b"-----BEGIN CERTIFICATE-----"));
        let loaded = prepare(Profile::Http3, Some(&pair))?;
        assert_eq!(loaded.directory_sync, [None, None]);
        assert!(key.as_slice() == read_key(&pair.key)?.as_slice());
        fs::remove_file(missing)?;
    }
    let recovered = prepare(Profile::Http3, Some(&pair))?;
    assert!(
        recovered
            .directory_sync
            .into_iter()
            .all(|entry| entry.is_some())
    );
    Ok(())
}

#[test]
fn file_growth_after_open_respects_the_byte_bound() -> Result<(), Failure> {
    let scratch = gnunet_test_fixtures::private_directory()?;
    let pair = pair(scratch.path());
    let directory = Directory::open(scratch.path())?;
    let mut writer = directory.create_private_file("certificate".as_ref())?;
    writer.write_all(b"a")?;
    let input = CredentialFile::open(&pair.certificate, 3)?;
    writer.write_all(b"bc")?;
    assert_eq!(input.read()?.as_slice(), b"abc");

    let input = CredentialFile::open(&pair.certificate, 3)?;
    writer.write_all(b"d")?;
    let error = input.read().err();
    assert_eq!(
        error
            .as_deref()
            .and_then(|error| error.downcast_ref::<io::Error>())
            .map(io::Error::kind),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}
