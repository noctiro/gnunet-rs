//! Real persisted identity, writer exclusion and crash-refusal behavior.
use gnunet_pils_host::identity::{load_or_create, load_or_initialize_public_key, read_public_key};
use std::{fs, io, path::PathBuf};
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("entropy"))?;
        let base = fs::canonicalize(std::env::temp_dir())?;
        let name = format!("gnunet-pils-identity-{:032x}", u128::from_be_bytes(random));
        gnunet_native::filesystem::Directory::open(&base)?
            .create_private_directory(std::ffi::OsStr::new(&name))?;
        let path = base.join(name);
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn durable_create_reopen_and_exclusive_writer_preserve_the_initial_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("private.key");
    assert_eq!(
        read_public_key(&path).err().map(|error| error.kind()),
        Some(io::ErrorKind::NotFound)
    );
    let configured = load_or_initialize_public_key(&path)?;
    let (initial, lease) = load_or_create(&path)?;
    assert_eq!(initial.initial_public_key(), configured);
    assert_eq!(load_or_initialize_public_key(&path)?, configured);
    let persisted = fs::read(&path)?;
    assert_eq!(persisted.len(), 32);
    assert_eq!(
        load_or_create(&path).err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert_eq!(fs::read(&path)?, persisted);
    assert_eq!(read_public_key(&path)?, configured);
    drop(lease);
    let (reloaded, _lease) = load_or_create(&path)?;
    assert_eq!(reloaded.initial_public_key(), configured);
    Ok(())
}
#[cfg(feature = "initial-signer")]
#[test]
fn signing_uses_the_persisted_initial_identity() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("private.key");
    let expected = load_or_initialize_public_key(&path)?;
    let key = gnunet_pils_host::identity::load_existing(&path)?.into_initial_signing_key();
    let statement = b"persisted initial identity";
    expected.verify_message(statement, &key.sign_raw(statement))?;
    Ok(())
}

#[cfg(feature = "derivation")]
#[test]
fn consuming_the_initial_key_preserves_the_persisted_derivation()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_pils::{MasterKey, Profile};
    use std::io::Read;
    use zeroize::Zeroizing;

    let scratch = Scratch::new()?;
    let path = scratch.0.join("private.key");
    let (initial, _lease) = load_or_create(&path)?;
    let public = initial.initial_public_key();
    let master = initial.into_master_key();
    let mut persisted = Zeroizing::new([0; 32]);
    fs::File::open(&path)?.read_exact(persisted.as_mut())?;
    let imported = MasterKey::from_seed(*persisted);
    let hash = [3; 64];
    let profile = Profile::Reference029;
    let public_from_seed =
        |seed: &[u8; 32]| gnunet_eddsa::EddsaPrivateKey::from_seed(*seed).public_key();
    let active = master.with_active_seed(&hash, profile, public_from_seed)?;
    assert_eq!(
        active,
        imported.with_active_seed(&hash, profile, public_from_seed)?
    );
    assert_ne!(active, public);
    Ok(())
}
#[test]
fn truncated_existing_key_is_never_replaced_by_a_new_identity() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("private.key");
    fs::write(&path, b"partial")?;
    assert_eq!(
        load_or_create(&path).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(fs::read(&path)?, b"partial");
    Ok(())
}
#[cfg(unix)]
#[test]
fn actual_key_permissions_are_private_and_public_readability_is_rejected() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new()?;
    let path = scratch.0.join("private.key");
    let (_master, _lease) = load_or_create(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        read_public_key(&path).err().map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}
