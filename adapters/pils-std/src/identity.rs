//! Official raw32 seed with an original private namespace and writer lease.
//! Synchronous preparation completes outside socket polling.
mod namespace;
#[cfg(feature = "identity-store")]
mod store;
use gnunet_eddsa::{EddsaPrivateKey, EddsaPublicKey};
use gnunet_native::filesystem::{
    BoundDirectory, EntryInfo, FileInfo, PrivateFileSnapshot, file_info,
    private_single_file_identity,
};
use namespace::{Authority, Namespace};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};
#[cfg(feature = "identity-store")]
pub use store::{KeyLease, load_or_create, load_or_initialize, load_or_initialize_public_key};
use zeroize::Zeroizing;

/// Zeroizing owner of the configured raw32 peer seed.
///
/// The initial identity is independent of any PILS announcement or active epoch.
/// This owner does not expose seed bytes, cloning or debug formatting.
pub struct InitialPeerKey(Zeroizing<[u8; 32]>);
impl InitialPeerKey {
    /// Project the initial Ed25519 public key without granting active authority.
    #[must_use]
    pub fn initial_public_key(&self) -> EddsaPublicKey {
        EddsaPrivateKey::from_seed(*self.0).public_key()
    }

    /// Transfer the initial signing capability for protocols that use the raw key.
    #[must_use]
    #[cfg(feature = "initial-signer")]
    pub fn into_initial_signing_key(self) -> EddsaPrivateKey {
        EddsaPrivateKey::from_seed(*self.0)
    }

    /// Transfer the seed owner to the PILS derivation engine.
    #[cfg(feature = "derivation")]
    #[must_use]
    pub fn into_master_key(self) -> gnunet_pils::MasterKey {
        self.0.into()
    }
}

fn exact(file: &File) -> io::Result<FileInfo> {
    let observed = file_info(file)?;
    let info = match observed {
        EntryInfo::File(info) if info.bytes == 32 => info,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("PILS requires an exact raw32 file: observed={observed:?}"),
            ));
        }
    };
    let private = private_single_file_identity(file)?;
    if private != info.identity {
        return Err(io::Error::other(format!(
            "PILS private key observation changed: metadata={info:?}, private_identity={private:?}"
        )));
    }
    Ok(info)
}
fn read_key(
    namespace: &Namespace<impl Authority>,
    file: &mut File,
) -> io::Result<(InitialPeerKey, PrivateFileSnapshot)> {
    let before = exact(file)?;
    namespace.verify_key_name(before.identity)?;
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(bytes.as_mut())?;
    let mut trailing = Zeroizing::new([0; 1]);
    let trailing_bytes = file.read(trailing.as_mut())?;
    if trailing_bytes != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "PILS key changed during read: unexpected_tail={trailing_bytes}, before={before:?}"
            ),
        ));
    }
    let snapshot =
        namespace.confirm_key_read(file, PrivateFileSnapshot::new(before, bytes.as_ref()))?;
    Ok((InitialPeerKey(bytes), snapshot))
}
struct ExistingKey {
    namespace: Namespace<BoundDirectory>,
    file: File,
}

impl ExistingKey {
    fn open(path: &Path) -> io::Result<Self> {
        let namespace = Namespace::existing(path)?;
        let file = namespace.open_key()?;
        Ok(Self { namespace, file })
    }

    fn read(mut self) -> io::Result<InitialPeerKey> {
        let (key, _) = read_key(&self.namespace, &mut self.file)?;
        Ok(key)
    }
}

/// Read an existing private raw32 seed without creating a lock, key or directory.
/// Callers exclude concurrent namespace administration and file mutation.
pub fn load_existing(path: &Path) -> io::Result<InitialPeerKey> {
    ExistingKey::open(path)?.read()
}

/// Read the configured initial public identity without creating a key or acquiring a writer lease.
pub fn read_public_key(path: &Path) -> io::Result<EddsaPublicKey> {
    Ok(load_existing(path)?.initial_public_key())
}
