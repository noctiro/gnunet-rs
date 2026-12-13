use super::*;
use gnunet_native::filesystem::Directory;
use gnunet_test_fixtures::{PrivateDirectory, private_directory};
use std::{ffi::OsStr, fs, path::Path};

struct Scratch {
    _root: PrivateDirectory,
    path: PathBuf,
}

impl Scratch {
    fn new() -> io::Result<Self> {
        let root = private_directory()?;
        let name = OsStr::new("proof-store");
        Directory::open(root.path())?.create_private_directory(name)?;
        let path = root.path().join(name);
        Ok(Self { _root: root, path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[test]
fn actual_raw8_is_atomic_and_kernel_fence_releases_without_pid_guessing()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    let mut first = Store::open(path.clone())?;
    assert_eq!(first.loaded()?, None);
    let barrier = Directory::open(scratch.path())?.sync()?;
    assert_eq!(first.directory_sync(), barrier);
    assert!(matches!(
        Store::open(path.clone()),
        Err(Error {
            stage: Stage::Fence,
            ..
        })
    ));
    first.commit([0; 8])?;
    let staging = first.staging_name.as_encoded_bytes().as_ptr();
    let original_name = first.staging_name.clone();
    assert_eq!(first.loaded()?, Some([0; 8]));
    assert_eq!(fs::read(&path)?, [0; 8]);
    first.commit([3; 8])?;
    assert_eq!(first.staging_name.as_encoded_bytes().as_ptr(), staging);
    assert_ne!(first.staging_name, original_name);
    for name in [&original_name, &first.staging_name] {
        let suffix = name
            .as_encoded_bytes()
            .strip_prefix(b"proof.new-")
            .ok_or("invalid staging prefix")?;
        assert_eq!(suffix.len(), 32);
        assert!(suffix.iter().all(u8::is_ascii_hexdigit));
        assert!(!scratch.path().join(name).try_exists()?);
    }
    assert_eq!(fs::read(&path)?, [3; 8]);
    assert_eq!(fs::metadata(&path)?.len(), 8);
    assert!(first.quiescent()?);
    drop(first);
    assert!(scratch.path().join("proof.nse-lock").is_file());
    let second = Store::open(path)?;
    assert_eq!(second.loaded()?, Some([3; 8]));
    assert!(second.quiescent()?);
    Ok(())
}
#[test]
fn lost_fence_after_rename_retains_original_unknown_until_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let live = scratch.path().join("live");
    fs::create_dir(&live)?;
    let path = live.join("proof");
    fs::write(&path, [1; 8])?;
    let mut store = Store::open(path.clone())?;
    let fence = live.join("proof.nse-lock");
    let moved = scratch.path().join("moved-fence");
    let mut displaced = Ok(());
    let result = store.commit_observed([2; 8], || {
        displaced = fs::rename(&fence, &moved);
    });
    displaced?;
    assert!(matches!(
        result,
        Err(Error {
            stage: Stage::DirectorySync,
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert_eq!(fs::read(&path)?, [2; 8]);
    assert!(store.quiescent().is_err());
    assert!(store.loaded().is_err());
    assert!(matches!(
        store.commit([9; 8]),
        Err(Error {
            stage: Stage::Recovery,
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert!(store.recover().is_err());
    fs::rename(&moved, &fence)?;
    assert!(!store.quiescent()?);
    assert_eq!(store.recover()?, Some([2; 8]));
    assert!(store.quiescent()?);
    assert_eq!(store.loaded()?, Some([2; 8]));
    store.commit([4; 8])?;
    assert_eq!(fs::read(live.join("proof"))?, [4; 8]);
    Ok(())
}
#[test]
fn malformed_file_and_replaced_fence_never_authorize_another_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    fs::write(&path, [7; 9])?;
    assert!(matches!(
        Store::open(path.clone()),
        Err(Error {
            stage: Stage::Read,
            ..
        })
    ));
    fs::remove_file(&path)?;
    let mut store = Store::open(path.clone())?;
    fs::rename(
        scratch.path().join("proof.nse-lock"),
        scratch.path().join("old-lock"),
    )?;
    fs::write(scratch.path().join("proof.nse-lock"), [])?;
    assert!(store.quiescent().is_err());
    assert!(store.loaded().is_err());
    assert!(matches!(
        store.commit([5; 8]),
        Err(Error {
            stage: Stage::Fence,
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert!(!path.exists());
    Ok(())
}
#[test]
fn staging_cleanup_never_deletes_a_replacement() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let namespace = Namespace::open(&scratch.path().join("proof"))?;
    let mut name = OsString::new();
    let file = namespace.staging(&mut name)?;
    let path = scratch.path().join(&name);
    fs::rename(&path, scratch.path().join("saved-stage"))?;
    fs::write(&path, [9])?;
    assert!(namespace.discard(&name, &file).is_err());
    assert_eq!(fs::read(&path)?, [9]);
    Ok(())
}
fn postrename_readback_refusal_case(recovery: bool) -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    let saved = scratch.path().join("original-renamed-proof");
    let mut store = Store::open(path.clone())?;
    store.commit([1; 8])?;
    // The real replacement has already happened and its original bytes were
    // fsynced. Make only the subsequent exact readback fail on an actual
    // non-regular filesystem object, retaining the original replacement.
    let result = store.commit_observed([2; 8], || {
        assert!(fs::rename(&path, &saved).is_ok());
        assert!(fs::create_dir(&path).is_ok());
    });
    let original = result.err().ok_or("readback unexpectedly succeeded")?;
    assert_eq!(
        store.unknown.as_ref().map(|pending| pending.bytes),
        Some([2; 8])
    );
    let failure = if recovery {
        store
            .recover()
            .err()
            .ok_or("recovery adopted wrong object")?
    } else {
        original
    };
    assert_eq!(failure.stage, Stage::Read);
    assert_eq!(failure.outcome, Outcome::Unknown);
    assert!(matches!(
        store.loaded(),
        Err(Error {
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert!(matches!(
        store.commit([3; 8]),
        Err(Error {
            outcome: Outcome::Unknown,
            ..
        })
    ));
    fs::remove_dir(&path)?;
    fs::rename(&saved, &path)?;
    assert_eq!(store.recover()?, Some([2; 8]));
    assert_eq!(store.loaded()?, Some([2; 8]));
    store.commit([3; 8])?;
    assert_eq!(store.loaded()?, Some([3; 8]));
    Ok(())
}
#[test]
fn postrename_readback_refusal_never_reports_not_committed()
-> Result<(), Box<dyn std::error::Error>> {
    postrename_readback_refusal_case(false)
}
#[test]
fn postrename_readback_recovery_refusal_never_reports_not_committed()
-> Result<(), Box<dyn std::error::Error>> {
    postrename_readback_refusal_case(true)
}

#[test]
fn regular_proofs_load_without_private_file_permissions() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    fs::write(&path, [4; 8])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    }
    assert_eq!(Store::open(path)?.loaded()?, Some([4; 8]));
    Ok(())
}

#[test]
fn changed_original_stays_unsettled_until_exact_recovery() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    let mut store = Store::open(path.clone())?;
    let mut edited = Ok(());
    let result = store.commit_observed([2; 8], || edited = fs::write(&path, [3; 8]));
    edited?;
    assert!(matches!(
        result,
        Err(Error {
            stage: Stage::Recovery,
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert!(store.recover().is_err());
    for size in [7, 9] {
        fs::write(&path, vec![2; size])?;
        assert!(matches!(
            store.recover(),
            Err(Error {
                stage: Stage::Read,
                outcome: Outcome::Unknown,
                ..
            })
        ));
        assert!(!store.quiescent()?);
    }
    fs::write(&path, [2; 8])?;
    assert_eq!(store.recover()?, Some([2; 8]));
    assert!(store.quiescent()?);
    Ok(())
}

#[test]
fn equal_bytes_in_a_replacement_cannot_settle_the_original_publication()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.path().join("proof");
    let original = scratch.path().join("original");
    let mut store = Store::open(path.clone())?;
    store.commit([1; 8])?;
    let failed = store.commit_observed([2; 8], || {
        assert!(fs::rename(&path, &original).is_ok());
        assert!(fs::write(&path, [2; 8]).is_ok());
    });
    assert!(matches!(
        failed,
        Err(Error {
            stage: Stage::Read,
            outcome: Outcome::Unknown,
            ..
        })
    ));
    assert!(store.recover().is_err());
    assert!(!store.quiescent()?);
    fs::remove_file(&path)?;
    fs::rename(&original, &path)?;
    assert_eq!(store.recover()?, Some([2; 8]));
    assert!(store.quiescent()?);
    Ok(())
}
