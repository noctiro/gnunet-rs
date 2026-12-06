//! The original snapshot writer owns staging, verification and retirement.

use super::{ObjectId, ObjectName, Record, SnapshotCut};
use crate::backend::{
    Body, Committed, DirectoryBarrier, DirectorySync, Failure, HeldFile, Store, failure, os,
};
use gnunet_native::filesystem::{private_data_file_info, publication};
use gnunet_types::Error;
use sha2::{Digest, Sha512};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    num::NonZeroU64,
    sync::Arc,
};
use zeroize::Zeroizing;

impl Store {
    /// IDs selected by the original verified root, in emission order.
    pub fn selected_objects(&self) -> Result<impl Iterator<Item = ObjectId> + '_, Error> {
        let selection = self.selection.as_ref().ok_or(Error::InvalidInput)?;
        if self.failure.is_some() {
            return Err(Error::Closed);
        }
        Ok(selection.records.iter().map(|record| ObjectId {
            owner: selection.owner.clone(),
            name: record.name,
        }))
    }

    /// Read only an object selected by the currently held root. The returned
    /// bytes are bound to that root; no unattached staging file can be read.
    ///
    /// # Errors
    /// Refuses an unselected ID, a lost storage fence or an altered object.
    pub fn read_object(&self, id: &ObjectId) -> Result<Zeroizing<Vec<u8>>, Failure> {
        if self.failure.is_some() {
            return Err(failure("object-selection-closed", Error::Closed, None));
        }
        self.fence()?;
        let selection = self
            .selection
            .as_ref()
            .ok_or_else(|| failure("object-selection-disabled", Error::InvalidInput, None))?;
        let index = selection.locate(id)?;
        let record = selection.records[index];
        let mut bytes = Zeroizing::new(Vec::new());
        let length = record.len as usize;
        bytes
            .try_reserve_exact(length)
            .map_err(|_| failure("object-allocation", Error::Capacity, None))?;
        bytes.resize(length, 0);
        self.check_object(record, |file| {
            file.read_exact(&mut bytes)?;
            Ok(Sha512::digest(&bytes[..]).into())
        })?;
        self.fence()?;
        Ok(bytes)
    }

    /// Publish the checkpoint and its exact object selection under one root.
    /// A new object is synced and verified before the root can select it.
    ///
    /// # Errors
    /// An ordinary store accepts checkpoint-only cuts. A selected cut also
    /// requires a valid prior selection, bounded sizes and directory sync.
    pub fn commit_cut(
        &mut self,
        expected: u64,
        cut: SnapshotCut,
    ) -> Result<Committed, Arc<Failure>> {
        self.commit_cut_selected(expected, cut)
            .map(|(receipt, _)| receipt)
    }

    pub(crate) fn commit_cut_selected(
        &mut self,
        expected: u64,
        cut: SnapshotCut,
    ) -> Result<(Committed, Option<ObjectId>), Arc<Failure>> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let generation = self.generation();
        let Some(selection) = &mut self.selection else {
            if cut.object.is_some() {
                return Err(failure("object-selection-disabled", Error::InvalidInput, None).into());
            }
            return self
                .commit_image(expected, cut.checkpoint, DirectoryBarrier::Observe)
                .map(|receipt| (receipt, None));
        };
        if expected != generation || cut.checkpoint.len() > selection.checkpoint_bytes {
            return Err(failure("commit-precondition", Error::InvalidInput, None).into());
        }
        let needs_barrier = cut.object.is_some() || !selection.records.is_empty();
        if needs_barrier && selection.directory_sync != DirectorySync::Synchronized {
            return Err(failure("object-directory-sync", Error::Storage, None).into());
        }
        let mut replaced = None;
        let added = if let Some(edit) = &cut.object {
            if let Some(id) = &edit.previous {
                replaced = Some(selection.locate(id)?);
            } else {
                if selection.records.len() >= usize::from(selection.limits.count) {
                    return Err(failure("object-directory-size", Error::Capacity, None).into());
                }
                selection
                    .records
                    .try_reserve(1)
                    .map_err(|_| failure("object-directory-allocation", Error::Capacity, None))?;
            }
            let id = expected
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .ok_or_else(|| failure("generation", Error::Overflow, None))?;
            let len = u32::try_from(edit.bytes.len())
                .ok()
                .filter(|&n| n > 0 && n <= selection.limits.bytes)
                .ok_or_else(|| failure("object-size", Error::Capacity, None))?;
            Some(Record {
                name: ObjectName(id),
                len,
                digest: Sha512::digest(&edit.bytes[..]).into(),
            })
        } else {
            None
        };
        let directory = selection.directory(replaced, added)?;
        let body = cut.checkpoint;
        let size = directory.len() + body.len();
        let root = Body::encoded(size, move |out| {
            out.write_all(&directory)?;
            body.write(out)
        });

        let prior_retired = selection.retired;
        let staged: Result<(), Failure> = (|| {
            if prior_retired.is_some() || added.is_some() {
                self.fence()?;
            }
            if let Some(id) = prior_retired {
                self.retire_object(id)?;
            }
            if let (Some(record), Some(edit)) = (added, cut.object) {
                self.stage_object(record, &edit.bytes)?;
            }
            Ok(())
        })();
        if let Err(error) = staged {
            let error = Arc::new(error);
            self.failure = Some(error.clone());
            return Err(error);
        }

        // Keep staged and prior objects after any failed root attempt. Recovery
        // chooses the actual root before removing files from either generation.
        let barrier = if needs_barrier {
            DirectoryBarrier::Require
        } else {
            DirectoryBarrier::Observe
        };
        let receipt = self.commit_image(expected, root, barrier)?;
        let selection = self
            .selection
            .as_mut()
            .ok_or_else(|| failure("object-selection-disabled", Error::OutcomeUnknown, None))?;
        selection.directory_sync = selection.directory_sync.combine(receipt.directory_sync());
        selection.retired = replaced.map(|i| selection.records.remove(i).name);
        let object = added.map(|record| ObjectId {
            owner: selection.owner.clone(),
            name: record.name,
        });
        selection.records.extend(added);
        Ok((receipt, object))
    }

    pub(in crate::backend) fn recover_selection(
        &mut self,
        records: Vec<Record>,
        directory_sync: DirectorySync,
    ) -> Result<(), Failure> {
        if !records.is_empty() && directory_sync != DirectorySync::Synchronized {
            return Err(failure("object-directory-sync", Error::Storage, None));
        }
        for &record in &records {
            self.check_object(record, |file| hash_file(file, record.len))?;
        }
        self.fence()?;
        if self.generation() != 0 && directory_sync == DirectorySync::Synchronized {
            for entry in self.dir.entries().map_err(|e| os("enumerate-objects", e))? {
                let name = entry.map_err(|e| os("enumerate-objects", e))?;
                if let Some(id) = ObjectName::parse(&name)
                    && records
                        .binary_search_by_key(&id, |record| record.name)
                        .is_err()
                {
                    self.retire_object(id)?;
                }
            }
        }
        let selection = self
            .selection
            .as_mut()
            .ok_or_else(|| failure("object-selection-disabled", Error::InvalidInput, None))?;
        selection.records = records;
        selection.directory_sync = directory_sync;
        self.fence()
    }

    fn stage_object(&self, record: Record, bytes: &[u8]) -> Result<(), Failure> {
        let name = record.name.filename();
        let name = OsStr::new(&name);
        let file = self
            .dir
            .create_private_file(name)
            .map_err(|e| os("create-object", e))?;
        let mut held = HeldFile::qualify_created(file, "object-policy", |original| {
            self.dir.remove_file(name, original)
        })?;
        let staged = (|| {
            held.file
                .write_all(bytes)
                .map_err(|e| os("write-object", e))?;
            publication::seal_retained(&self.dir, name, &mut held.file, u64::from(record.len))
                .map_err(|error| os(error.stage, error.cause))?;
            self.check_held(record, name, &mut held, |file| hash_file(file, record.len))?;
            if self
                .dir
                .sync()
                .map_err(|e| os("sync-object-directory", e))?
                != DirectorySync::Synchronized
            {
                return Err(failure("object-directory-sync", Error::Storage, None));
            }
            self.fence()
        })();
        staged.map_err(|mut error| {
            error.cleanup = self
                .dir
                .remove_file(name, &held.file)
                .and_then(|()| self.dir.sync().map(|_| ()))
                .err();
            error
        })
    }

    fn check_object(
        &self,
        record: Record,
        check: impl FnOnce(&mut File) -> io::Result<[u8; 64]>,
    ) -> Result<(), Failure> {
        let name = record.name.filename();
        let name = OsStr::new(&name);
        let file = self.dir.open_file(name).map_err(|e| os("open-object", e))?;
        let mut held = HeldFile::qualify(file, "object-policy")?;
        self.check_held(record, name, &mut held, check)
    }

    fn check_held(
        &self,
        record: Record,
        name: &OsStr,
        held: &mut HeldFile,
        check: impl FnOnce(&mut File) -> io::Result<[u8; 64]>,
    ) -> Result<(), Failure> {
        use std::io::{Seek, SeekFrom};
        let before = private_data_file_info(&held.file).map_err(|e| os("object-policy", e))?;
        if before.identity != held.identity || before.bytes != u64::from(record.len) {
            return Err(failure("object-size-or-identity", Error::Storage, None));
        }
        held.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| os("object-seek", e))?;
        if check(&mut held.file).map_err(|e| os("object-read", e))? != record.digest {
            return Err(failure("object-checksum", Error::Storage, None));
        }
        let after = private_data_file_info(&held.file).map_err(|e| os("object-policy", e))?;
        if before != after
            || !self
                .dir
                .same_file(name, &held.file)
                .map_err(|e| os("object-fence", e))?
        {
            return Err(failure("object-fence", Error::Storage, None));
        }
        Ok(())
    }

    fn retire_object(&self, id: ObjectName) -> Result<(), Failure> {
        let name = id.filename();
        let name = OsStr::new(&name);
        let file = match self.dir.open_file(name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(os("open-retired-object", error)),
        };
        let held = HeldFile::qualify(file, "retired-object-policy")?;
        self.dir
            .remove_file(name, &held.file)
            .map_err(|e| os("retire-object", e))?;
        self.dir.sync().map_err(|e| os("sync-retired-object", e))?;
        Ok(())
    }
}

fn hash_file(file: &mut File, mut length: u32) -> io::Result<[u8; 64]> {
    let mut hash = Sha512::new();
    let mut buffer = Zeroizing::new([0; 8192]);
    while length != 0 {
        let count = length.min(buffer.len() as u32);
        let bytes = &mut buffer[..count as usize];
        file.read_exact(bytes)?;
        hash.update(bytes);
        length -= count;
    }
    Ok(hash.finalize().into())
}
