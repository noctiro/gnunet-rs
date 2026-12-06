use super::*;
use gnunet_crypto::hash512;
use gnunet_fs::content::{self, BLOCK_BYTES, TAG_BYTES};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::{ffi::OsStringExt, fs::MetadataExt};
use std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
struct Directory(PathBuf);
impl Directory {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "gnunet-fs-index-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn database(&self) -> PathBuf {
        self.0.join("index")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn actual_validation_duplicate_path_sorted_list_cancel_and_durable_unindex() -> TestResult {
    let directory = Directory::new()?;
    #[cfg(unix)]
    let name = OsString::from_vec(if cfg!(target_vendor = "apple") {
        b"original-\xc3\xa9".to_vec()
    } else {
        b"original-\xff".to_vec()
    });
    #[cfg(windows)]
    let name = OsString::from("original-雪");
    let path = directory.0.join(name);
    let other = directory.0.join("same-content");
    let bytes = vec![0x35; BLOCK_BYTES + 13];
    fs::write(&path, &bytes)?;
    fs::write(&other, &bytes)?;
    let file_id = hash512(&bytes);
    let mut index = Index::open(
        directory.database(),
        Limits {
            max_entries: 2,
            ..Limits::default()
        },
    )?;
    let parent = gnunet_native::filesystem::Directory::open(&directory.0)?;
    let root = parent.open_directory("index".as_ref())?;
    let values = root.open_directory("values".as_ref())?;
    let barrier = parent.sync()?.combine(root.sync()?).combine(values.sync()?);
    assert_eq!(index.directory_sync(), Some(barrier));
    assert!(matches!(
        index.register([0; 64], &path, 0, 0),
        Err(Error::HashMismatch)
    ));
    assert!(index.entries()?.next().is_none());
    assert!(matches!(
        index.register_with(file_id, &path, 0, 0, |count| count == 0),
        Err(Error::Protocol(ProtocolError::Cancelled))
    ));
    assert!(index.entries()?.next().is_none());
    let registered = index.register(file_id, &path, 0, 0)?;
    assert!(registered.added);
    assert_eq!(registered.verification, Verification::WholeFileHash);
    let duplicate = index.register(file_id, &other, 0, 0)?;
    assert!(!duplicate.added);
    assert_eq!(
        index
            .entries()?
            .next()
            .ok_or("missing original entry")?
            .filename,
        crate::input::protocol_filename(&path)?.as_ref()
    );
    #[cfg(unix)]
    {
        let native_device = u64::try_from(u128::from(
            nix::sys::statvfs::fstatvfs(File::open(&path)?)?.filesystem_id(),
        ))?;
        let identifiers =
            index.register(file_id, &path, native_device, fs::metadata(&path)?.ino())?;
        assert_eq!(identifiers.verification, Verification::Identifiers);
    }
    #[cfg(windows)]
    {
        let fallback = index.register(file_id, &path, u64::MAX, u64::MAX)?;
        assert_eq!(fallback.verification, Verification::WholeFileHash);
        assert!(matches!(
            index.register([0; 64], &path, u64::MAX, u64::MAX),
            Err(Error::HashMismatch)
        ));
    }
    let empty = directory.0.join("empty");
    fs::write(&empty, [])?;
    let empty_id = hash512(&[]);
    assert!(index.register(empty_id, &empty, 0, 0)?.added);
    let mut empty_output = [0xa7; TAG_BYTES + 1];
    let mut empty_wire = [0; TAG_BYTES];
    let query = content::encode_data(&[], &mut empty_wire)?.key().query;
    for offset in [0, 1] {
        let record = OnDemand {
            file_id: empty_id,
            offset,
        }
        .encode();
        assert_eq!(
            index.resolve(&query, &record, &mut empty_output)?.bytes(),
            empty_wire
        );
        assert_eq!(empty_output[TAG_BYTES], 0xa7);
    }
    let expected = {
        let mut ids = [file_id, empty_id];
        ids.sort_unstable();
        ids
    };
    let first = index
        .entry_after(None)?
        .ok_or("first entry missing")?
        .file_id;
    let second = index
        .entry_after(Some(&first))?
        .ok_or("second entry missing")?
        .file_id;
    assert_eq!([first, second], expected);
    assert!(index.entry_after(Some(&second))?.is_none());
    index.checkpoint()?;
    drop(index);
    let mut index = Index::open(directory.database(), Limits::default())?;
    assert_eq!(index.entries()?.len(), 2);
    assert!(index.remove(&file_id)?);
    assert!(!index.remove(&file_id)?);
    drop(index);
    let mut index = Index::open(directory.database(), Limits::default())?;
    let entries: Vec<_> = index.entries()?.map(|entry| entry.file_id).collect();
    assert_eq!(entries, [empty_id]);
    Ok(())
}

#[test]
fn recovery_rejects_a_same_length_corrupt_registration() -> TestResult {
    let directory = Directory::new()?;
    let path = directory.0.join("source");
    let body = b"original contents";
    fs::write(&path, body)?;
    let database = directory.database();
    let mut index = Index::open(&database, Limits::default())?;
    index.register(hash512(body), &path, 0, 0)?;
    index.checkpoint()?;
    drop(index);

    let value = fs::read_dir(database.join("values"))?
        .next()
        .ok_or("registration value missing")??
        .path();
    let mut bytes = fs::read(&value)?;
    *bytes.last_mut().ok_or("registration value empty")? ^= 1;
    fs::write(value, bytes)?;

    assert!(matches!(
        Index::open(database, Limits::default()),
        Err(Error::Storage(backend::Error {
            cause: backend::Cause::Protocol(ProtocolError::Authentication),
            ..
        }))
    ));
    Ok(())
}

#[test]
fn type6_resolves_real_partial_tail_and_refuses_modified_or_unindexed_sources() -> TestResult {
    let directory = Directory::new()?;
    let path = directory.0.join("source");
    let body: Vec<_> = (0..BLOCK_BYTES + 21)
        .map(|i| (i * 19 + i / BLOCK_BYTES) as u8)
        .collect();
    fs::write(&path, &body)?;
    let file_id = hash512(&body);
    let mut index = Index::open(directory.database(), Limits::default())?;
    index.register(file_id, &path, 0, 0)?;
    let mut expected = vec![0; BLOCK_BYTES + TAG_BYTES];
    let encoded = content::encode_data(&body[BLOCK_BYTES..], &mut expected)?;
    let query = encoded.key().query;
    let length = encoded.bytes().len();
    let record = OnDemand {
        file_id,
        offset: BLOCK_BYTES as u64,
    };
    assert_eq!(OnDemand::decode(&record.encode())?, record);
    let mut output = vec![0xa7; length + 3];
    assert!(matches!(
        index.resolve(&query, &record.encode()[..OnDemand::BYTES - 1], &mut output),
        Err(Error::MalformedRecord)
    ));
    assert!(output.iter().all(|&byte| byte == 0xa7));
    let resolved = index.resolve(&query, &record.encode(), &mut output)?;
    assert_eq!(resolved.bytes(), &expected[..length]);
    assert_eq!(resolved.source(), record);
    let owned =
        index.resolve_owned(&query, record, gnunet_wire::official::fs::CLIENT_PUT_PREFIX)?;
    assert_eq!(owned.bytes(), &expected[..length]);
    assert_eq!(owned.query(), &query);
    assert_eq!(&output[length..], &[0xa7; 3]);
    let mut tiny = [0x5a; 1];
    assert!(matches!(
        index.resolve(&query, &record.encode(), &mut tiny),
        Err(Error::Protocol(ProtocolError::Capacity))
    ));
    assert_eq!(tiny, [0x5a]);
    fs::write(&path, vec![0x91; body.len()])?;
    let error = index
        .resolve(&query, &record.encode(), &mut output)
        .err()
        .ok_or("modified source was accepted")?;
    assert!(matches!(error, Error::BlockMismatch));
    assert!(error.remove_on_demand_record());
    assert!(output[..length].iter().all(|byte| *byte == 0));
    assert_eq!(&output[length..], &[0xa7; 3]);
    assert!(index.remove(&file_id)?);
    let error = index
        .resolve(&query, &record.encode(), &mut output)
        .err()
        .ok_or("unindexed source was accepted")?;
    assert!(matches!(error, Error::NotIndexed));
    assert!(!error.remove_on_demand_record());
    Ok(())
}

#[test]
fn truncating_an_open_source_erases_partial_plaintext() -> TestResult {
    let directory = Directory::new()?;
    let path = directory.0.join("source");
    let body = [0x5a; 32];
    fs::write(&path, body)?;
    let block = source::Block::open(
        &path,
        OnDemand {
            file_id: hash512(&body),
            offset: 0,
        },
        BLOCK_BYTES as u64,
    )?;
    fs::OpenOptions::new().write(true).open(&path)?.set_len(3)?;
    let mut output = [0xa7; 32 + TAG_BYTES + 1];
    assert!(matches!(
        block.write(&[0; 64], &mut output),
        Err(Error::SourceChanged)
    ));
    assert_eq!(output[..32 + TAG_BYTES], [0; 32 + TAG_BYTES]);
    assert_eq!(output[32 + TAG_BYTES], 0xa7);
    Ok(())
}
