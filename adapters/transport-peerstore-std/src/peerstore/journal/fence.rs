//! Original directory, full native file identities and private writer exclusion.
use super::{JournalFailure, MAX_BYTES, OWNER_FILE, TEMP_PREFIX};
use gnunet_native::{
    DirectorySync,
    filesystem::{
        Directory, EntryInfo, FileIdentity, FileInfo, PrivateFileSnapshot, file_info,
        private_single_file_identity,
    },
};
use gnunet_types::Error;
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read},
    mem::DropGuard,
    path::{Path, PathBuf},
    sync::Arc,
};
pub(super) type Inode = FileIdentity;
const READBACK_BLOCK_BYTES: usize = 8192;

pub(super) enum Readback<T> {
    Missing,
    Exact(T),
    Different,
}

pub(super) struct Authority {
    pub(super) parent: PathBuf,
    pub(super) directory: Directory,
    directory_id: FileIdentity,
    lock: File,
    pub(super) lock_id: FileIdentity,
    pub(super) barrier: DirectorySync,
}
impl Authority {
    pub(super) fn open(parent: &Path) -> Result<Self, JournalFailure> {
        let directory =
            Directory::open(parent).map_err(|cause| JournalFailure::io("directory-open", cause))?;
        directory
            .validate_namespace()
            .map_err(|cause| JournalFailure::io("directory-policy", cause))?;
        let directory_id = FileIdentity::of(directory.as_file())
            .map_err(|cause| JournalFailure::io("directory-id", cause))?;
        let parent = fs::canonicalize(parent)
            .map_err(|cause| JournalFailure::io("directory-name", cause))?;
        let name = OsStr::new(OWNER_FILE);
        let lock = match directory.open_file_for_update(name) {
            Ok(file) => file,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => directory
                .create_private_file(name)
                .map_err(|cause| JournalFailure::io("lock-create", cause))?,
            Err(cause) => return Err(JournalFailure::io("lock-open", cause)),
        };
        let lock_id = private_single_file_identity(&lock)
            .map_err(|cause| JournalFailure::io("lock-policy", cause))?;
        lock.try_lock().map_err(|cause| match cause {
            fs::TryLockError::Error(cause) => JournalFailure::io("writer-lock", cause),
            cause @ fs::TryLockError::WouldBlock => JournalFailure {
                stage: "writer-lock",
                classification: Error::Conflict,
                io: Some(cause.into()),
                cleanup: None,
            },
        })?;
        let barrier = directory
            .sync()
            .map_err(|cause| JournalFailure::io("directory-sync", cause))?;
        let authority = Self {
            parent,
            directory,
            directory_id,
            lock,
            lock_id,
            barrier,
        };
        authority.verify()?;
        Ok(authority)
    }
    pub(super) fn verify(&self) -> Result<(), JournalFailure> {
        let selected = Directory::open(&self.parent)
            .map_err(|cause| JournalFailure::io("directory-authority", cause))?;
        let named = FileIdentity::of(selected.as_file())
            .map_err(|cause| JournalFailure::io("directory-id", cause))?;
        let held = FileIdentity::of(self.directory.as_file())
            .map_err(|cause| JournalFailure::io("retained-directory", cause))?;
        let lock = FileIdentity::of(&self.lock)
            .map_err(|cause| JournalFailure::io("retained-lock", cause))?;
        let same = self
            .directory
            .same_file(OsStr::new(OWNER_FILE), &self.lock)
            .map_err(|cause| JournalFailure::io("lock-authority", cause))?;
        if named != self.directory_id || held != self.directory_id || lock != self.lock_id || !same
        {
            return Err(JournalFailure::protocol(
                "physical-authority",
                Error::Conflict,
            ));
        }
        self.directory
            .validate_namespace()
            .map_err(|cause| JournalFailure::io("directory-policy", cause))?;
        private_single_file_identity(&self.lock)
            .map_err(|cause| JournalFailure::io("lock-policy", cause))?;
        Ok(())
    }
    pub(super) fn read_snapshot(
        &self,
        name: &OsStr,
    ) -> Result<Option<(Vec<u8>, FileIdentity)>, JournalFailure> {
        let Some((mut file, before)) = self.open_readback(name)? else {
            return Ok(None);
        };
        let mut raw = Vec::new();
        raw.try_reserve_exact(before.bytes as usize)
            .map_err(|_| JournalFailure::protocol("read-allocation", Error::Capacity))?;
        raw.resize(before.bytes as usize, 0);
        read_exact(&mut file, &mut raw)?;
        self.finish_readback(name, &mut file, before, Some(&[&raw]))?;
        Ok(Some((raw, before.identity)))
    }

    pub(super) fn readback<'a, T, const N: usize>(
        &self,
        name: &OsStr,
        select: impl FnOnce(FileIdentity) -> Option<(T, [&'a [u8]; N])>,
    ) -> Result<Readback<T>, JournalFailure> {
        let Some((mut file, before)) = self.open_readback(name)? else {
            return Ok(Readback::Missing);
        };
        let length = before.bytes as usize;
        let expected = select(before.identity).filter(|(_, parts)| {
            parts
                .iter()
                .try_fold(length, |remaining, part| remaining.checked_sub(part.len()))
                == Some(0)
        });
        let mut block = [0; READBACK_BLOCK_BYTES];
        let verified = if let Some((tag, parts)) = expected {
            let mut equal = true;
            for part in parts {
                for chunk in part.chunks(READBACK_BLOCK_BYTES) {
                    let actual = &mut block[..chunk.len()];
                    read_exact(&mut file, actual)?;
                    equal = equal && actual == chunk;
                }
            }
            equal.then_some((tag, parts))
        } else {
            // Still prove the observed extent, EOF and name for a mismatch.
            let mut remaining = length;
            while remaining != 0 {
                let count = remaining.min(READBACK_BLOCK_BYTES);
                read_exact(&mut file, &mut block[..count])?;
                remaining -= count;
            }
            None
        };
        self.finish_readback(
            name,
            &mut file,
            before,
            verified.as_ref().map(|(_, parts)| parts.as_slice()),
        )?;
        Ok(verified.map_or(Readback::Different, |(tag, _)| Readback::Exact(tag)))
    }

    fn open_readback(&self, name: &OsStr) -> Result<Option<(File, FileInfo)>, JournalFailure> {
        let file = match self.directory.open_file(name) {
            Ok(file) => file,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(cause) => return Err(JournalFailure::io("readback-open", cause)),
        };
        let before = match file_info(&file)
            .map_err(|cause| JournalFailure::io("readback-metadata", cause))?
        {
            EntryInfo::File(info) if info.identity != self.lock_id => info,
            _ => return Err(JournalFailure::protocol("readback-kind", Error::Conflict)),
        };
        if before.bytes > MAX_BYTES as u64 {
            return Err(JournalFailure::protocol("read-capacity", Error::Capacity));
        }
        Ok(Some((file, before)))
    }

    fn finish_readback(
        &self,
        name: &OsStr,
        file: &mut File,
        before: FileInfo,
        verified: Option<&[&[u8]]>,
    ) -> Result<(), JournalFailure> {
        let mut trailing = [0];
        if file
            .read(&mut trailing)
            .map_err(|cause| JournalFailure::io("read", cause))?
            != 0
        {
            return Err(JournalFailure::protocol("read-growth", Error::Capacity));
        }
        let after =
            file_info(file).map_err(|cause| JournalFailure::io("readback-metadata", cause))?;
        if !self
            .directory
            .same_file(name, file)
            .map_err(|cause| JournalFailure::io("readback-name", cause))?
        {
            return Err(JournalFailure::protocol(
                "readback-changed",
                Error::Conflict,
            ));
        }
        if after != EntryInfo::File(before) {
            // Late metadata updates can only be settled by the original
            // private file and an independent match against the actual bytes.
            let parts = verified
                .ok_or_else(|| JournalFailure::protocol("readback-changed", Error::Conflict))?;
            PrivateFileSnapshot::from_verified_parts(before, parts)
                .verify(&self.directory, name, file)
                .map_err(|cause| JournalFailure {
                    stage: "readback-changed",
                    classification: Error::Conflict,
                    io: Some(cause),
                    cleanup: None,
                })?;
        }
        Ok(())
    }
    pub(super) fn sync(&self) -> Result<DirectorySync, JournalFailure> {
        self.verify()?;
        let observed = self
            .directory
            .sync()
            .map_err(|cause| JournalFailure::io("directory-sync", cause))?;
        self.verify()?;
        Ok(observed)
    }
}

fn read_exact(file: &mut File, bytes: &mut [u8]) -> Result<(), JournalFailure> {
    file.read_exact(bytes)
        .map_err(|cause| JournalFailure::io("read", cause))
}

pub(super) struct Temporary {
    authority: Arc<Authority>,
    name: OsString,
    pub(super) file: File,
    pub(super) inode: FileIdentity,
    cleaned: bool,
}
impl Temporary {
    pub(super) fn create(authority: Arc<Authority>) -> Result<Self, JournalFailure> {
        for _ in 0..16 {
            let mut nonce = [0; 16];
            gnunet_native::entropy::fill(&mut nonce)
                .map_err(|_| JournalFailure::protocol("temporary-entropy", Error::Entropy))?;
            let name = OsString::from(format!("{TEMP_PREFIX}{:032x}", u128::from_be_bytes(nonce)));
            let file = match authority.directory.create_private_file(&name) {
                Ok(file) => file,
                Err(cause) if cause.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(cause) => return Err(JournalFailure::io("temporary-open", cause)),
            };
            let mut cleanup = None;
            let pending = DropGuard::new(file, |file| {
                cleanup = discard(&authority.directory, &name, &file).err();
            });
            let inode = match private_single_file_identity(&pending) {
                Ok(inode) => inode,
                Err(cause) => {
                    drop(pending);
                    let mut failure = JournalFailure::io("temporary-metadata", cause);
                    failure.cleanup = cleanup;
                    return Err(failure);
                }
            };
            let file = DropGuard::dismiss(pending);
            return Ok(Self {
                authority,
                name,
                file,
                inode,
                cleaned: false,
            });
        }
        Err(JournalFailure::protocol(
            "temporary-collision",
            Error::Capacity,
        ))
    }
    pub(super) fn publish(&self, target: &OsStr) -> io::Result<()> {
        self.authority
            .directory
            .replace_file(&self.name, &self.file, target)
    }
    pub(super) fn present(&self) -> io::Result<bool> {
        match self.authority.directory.same_file(&self.name, &self.file) {
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(false),
            result => result,
        }
    }
    pub(super) fn discard(&mut self) -> io::Result<()> {
        self.cleaned = true;
        discard(&self.authority.directory, &self.name, &self.file)
    }
}
fn discard(directory: &Directory, name: &OsStr, file: &File) -> io::Result<()> {
    match directory.remove_file(name, file) {
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.cleaned {
            let _cleanup = self.discard();
        }
    }
}
