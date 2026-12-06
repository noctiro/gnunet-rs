//! Offline operation and real exclusive writer ownership with synthetic rows.
use super::*;
use gnunet_namestore::{OwnedRecords, RecordData, RecordFlags, RecordType, Row, SecretKey, Zone};
use gnunet_native::filesystem::Directory;
use gnunet_wire::official::{identity::KeyType, namestore::Records};
use std::{ffi::OsStr, fs, io, num::NonZeroU64, path::PathBuf};
use zeroize::Zeroizing;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        let root = std::env::temp_dir();
        let mut nonce = [0; 16];
        gnunet_native::entropy::fill(&mut nonce)?;
        let name = format!("gnunet-dbtool-{:032x}", u128::from_be_bytes(nonce));
        Directory::open(&root)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(root.join(name)))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn offline_reset_publishes_empty_authority_under_the_service_lease()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Scratch::new()?;
    let limits = Limits::default();
    let path = root.0.join("namestore");
    let options = Options::new(path.clone(), limits, limits.image_bytes)?;
    let (writer, _) = backend::Store::open(
        backend::Namespace::Namestore,
        path,
        backend::Limits {
            body_bytes: limits.image_bytes,
        },
    )?;
    drop(writer);

    // A crash after namespace publication can leave the first image absent.
    assert!(options.recover().is_err());
    options.maintain(Maintenance::Initialize)?;
    let (empty, mut store) = options.recover()?.into_parts();
    assert_eq!(store.generation(), 1);
    assert!(empty.snapshot()?.rows().is_empty());
    let mut fixture = [42; 36];
    fixture[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let records = OwnedRecords::serialize(
        &[RecordData {
            expiration_time: u64::MAX,
            record_type: RecordType::A,
            flags: RecordFlags::from_bits_preserve(0),
            data: &[192, 0, 2, 1],
        }],
        limits.record_bytes,
    )?;
    let zone = Zone::new(SecretKey::new(fixture)?);
    let withdrawal = NonZeroU64::new(200);
    let original = Core::new(
        limits,
        vec![
            Row::new(
                zone.clone(),
                b"original".to_vec(),
                records,
                Some(Zeroizing::new(b"test hint".to_vec())),
                1,
            )?,
            Row::restore(
                zone,
                b"withdrawn".to_vec(),
                OwnedRecords::copy(Records::empty()?, limits.record_bytes)?,
                None,
                2,
                withdrawal,
            )?,
        ],
        critical_type,
    )?;
    let receipt = store.commit(
        1,
        snapshot::encode_snapshot(&original.snapshot()?, limits.image_bytes)?,
    )?;
    assert_eq!(receipt.generation(), 2);
    assert!(
        matches!(options.recover(), Err(Error::Storage(error)) if error.stage == "writer-lock" && error.reason == Fault::Conflict)
    );
    drop(store);

    options.maintain(Maintenance::Initialize)?;
    let (mut existing, mut store) = options.recover()?.into_parts();
    assert_eq!(store.generation(), 2);
    let snapshot = existing.snapshot()?;
    assert_eq!(snapshot.rows().len(), 2);
    let row = snapshot.rows().first().ok_or("missing recovered row")?;
    let original = original.snapshot()?;
    let previous = original.rows().first().ok_or("missing original row")?;
    assert_eq!(row.label(), b"original");
    assert_eq!(row.hint(), Some(b"test hint".as_slice()));
    assert_eq!(row.records().serialized(), previous.records().serialized());
    assert_eq!(row.withdrawal(), None);
    let withdrawn = snapshot.rows().get(1).ok_or("missing withdrawn label")?;
    assert_eq!(withdrawn.label(), b"withdrawn");
    assert_eq!(withdrawn.records().count(), 0);
    assert_eq!(withdrawn.withdrawal(), withdrawal);

    let due = existing
        .next_withdrawal_retirement()
        .ok_or(Fault::NotReady)?;
    let transaction = existing
        .retire_withdrawals(due.get())?
        .ok_or(Fault::NotReady)?;
    let stage = existing.staged().ok_or(Fault::NotReady)?;
    let body = snapshot::encode_snapshot(stage.after, limits.image_bytes)?;
    existing.queued(&transaction)?;
    let receipt = store.commit(2, body)?;
    assert_eq!(receipt.generation(), 3);
    let _committed = existing.commit(&transaction)?;
    drop(store);

    let (compacted, store) = options.recover()?.into_parts();
    assert_eq!(store.generation(), 3);
    assert_eq!(compacted.next_withdrawal_retirement(), None);
    let compacted = compacted.snapshot()?;
    assert_eq!(compacted.rows().len(), 1);
    let preserved = compacted.rows().first().ok_or(Fault::NotReady)?;
    assert_eq!(preserved.label(), b"original");
    drop(store);

    options.maintain(Maintenance::Reset)?;
    let (reset, store) = options.recover()?.into_parts();
    assert_eq!(store.generation(), 4);
    assert!(reset.snapshot()?.rows().is_empty());
    Ok(())
}

#[test]
fn reset_can_replace_an_undecodable_inventory_with_an_intact_envelope()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let limits = Limits::default();
    let path = scratch.0.join("namestore");
    let options = Options::new(path.clone(), limits, limits.image_bytes)?;
    let (mut store, _) = backend::Store::open(
        backend::Namespace::Namestore,
        path,
        backend::Limits {
            body_bytes: limits.image_bytes,
        },
    )?;
    let malformed = backend::Body::encoded(snapshot::MIN_BODY_BYTES, |out| {
        out.write_all(b"GNMCORE2")?;
        out.write_all(&1u32.to_be_bytes())
    });
    assert_eq!(store.commit(0, malformed)?.generation(), 1);
    drop(store);
    assert!(matches!(
        options.recover(),
        Err(Error::Protocol(Fault::Storage))
    ));
    assert!(matches!(
        options.maintain(Maintenance::Initialize),
        Err(Error::Protocol(Fault::Storage))
    ));
    options.maintain(Maintenance::Reset)?;
    let (core, store) = options.recover()?.into_parts();
    assert!(core.snapshot()?.rows().is_empty());
    assert_eq!(store.generation(), 2);
    Ok(())
}
