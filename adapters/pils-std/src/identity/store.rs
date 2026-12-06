//! Private file publication and the retained original writer lease.
use super::{EddsaPublicKey, ExistingKey, InitialPeerKey, Namespace, read_key};
use gnunet_native::{
    DirectorySync,
    filesystem::{PrivateFileSnapshot, WriterNamespace},
};
use std::{fs::File, io, path::Path};
use zeroize::Zeroizing;

struct RawKey {
    file: File,
    key: InitialPeerKey,
    snapshot: PrivateFileSnapshot,
}

impl RawKey {
    fn read(namespace: &Namespace<WriterNamespace>, mut file: File) -> io::Result<Self> {
        let (key, snapshot) = read_key(namespace, &mut file)?;
        Ok(Self {
            file,
            key,
            snapshot,
        })
    }
}

/// Original key and exclusive cooperating-writer fence. Retain this lease until
/// physical streams close and the pure secret owner has been erased.
pub struct KeyLease {
    key: File,
    snapshot: PrivateFileSnapshot,
    namespace: Namespace<WriterNamespace>,
    directory_sync: DirectorySync,
}
impl KeyLease {
    /// Check the original directory and lock, and match the held private file
    /// and its current name to the snapshot captured at the final readback.
    /// A FreeBSD ctime change can trigger exact byte verification without
    /// changing the active key.
    pub fn verify_fence(&self) -> io::Result<()> {
        self.namespace
            .verify_key_snapshot(&self.key, &self.snapshot)
    }
    /// Actual naming-barrier capability, independently of successful file sync.
    /// Windows reports Unavailable; that is never a durable-name receipt.
    pub fn directory_sync(&self) -> DirectorySync {
        self.directory_sync
    }
}
/// Snapshot the configured initial key for a service that does not own the
/// persistent writer lease. Create a missing key with the normal publisher;
/// an existing key remains readable while PILS holds its writer lease.
pub fn load_or_initialize(path: &Path) -> io::Result<InitialPeerKey> {
    match ExistingKey::open(path) {
        Ok(existing) => return existing.read(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match Namespace::writer(path) {
        Ok(namespace) => load_locked(namespace).map(|(key, _lease)| key),
        // A concurrent launcher may have published the key after the initial open.
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => match ExistingKey::open(path) {
            Ok(existing) => existing.read(),
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => Err(error),
            Err(other) => Err(other),
        },
        Err(error) => Err(error),
    }
}
/// Obtain the configured initial public identity, publishing a missing key under a writer lease.
pub fn load_or_initialize_public_key(path: &Path) -> io::Result<EddsaPublicKey> {
    Ok(load_or_initialize(path)?.initial_public_key())
}

/// Load or create the official raw32 seed under a native private writer lock.
/// Only initial absence permits creation. Malformed/foreign objects are refused.
/// File synchronization is required; naming-barrier capability stays explicit.
/// Failed publication/barriers return no key or lease even with uncertain effects.
/// Callers own the namespace and exclude hostile mutation.
pub fn load_or_create(path: &Path) -> io::Result<(InitialPeerKey, KeyLease)> {
    load_locked(Namespace::writer(path)?)
}

fn load_locked(namespace: Namespace<WriterNamespace>) -> io::Result<(InitialPeerKey, KeyLease)> {
    let file = match namespace.open_key() {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return create(namespace),
        Err(error) => return Err(error),
    };
    let raw = RawKey::read(&namespace, file)?;
    namespace.sync_key(&raw.file)?;
    let directory_sync = namespace.sync()?;
    let reread = RawKey::read(&namespace, raw.file)?;
    if reread.snapshot.initial().identity != raw.snapshot.initial().identity
        || reread.key.0.as_ref() != raw.key.0.as_ref()
    {
        return Err(io::Error::other("PILS synchronized key changed"));
    }
    adopt(namespace, reread, directory_sync)
}
fn create(namespace: Namespace<WriterNamespace>) -> io::Result<(InitialPeerKey, KeyLease)> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(io::Error::other)?;
    let (file, directory_sync) = namespace.publish(&seed)?;
    // Publication consumed the synchronized writer. Read back through its
    // original read lease; no later pathname lookup selects a key.
    let raw = RawKey::read(&namespace, file)?;
    if raw.key.0.as_ref() != seed.as_ref() {
        return Err(io::Error::other("PILS published key readback changed"));
    }
    adopt(namespace, raw, directory_sync)
}
fn adopt(
    namespace: Namespace<WriterNamespace>,
    raw: RawKey,
    directory_sync: DirectorySync,
) -> io::Result<(InitialPeerKey, KeyLease)> {
    let lease = KeyLease {
        key: raw.file,
        snapshot: raw.snapshot,
        namespace,
        directory_sync,
    };
    lease.verify_fence()?;
    Ok((raw.key, lease))
}

#[cfg(test)]
mod tests;
