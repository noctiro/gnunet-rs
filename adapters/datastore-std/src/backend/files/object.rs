//! Immutable UID objects, bounded reads and original-object cleanup.
use super::super::Stored;
use super::{Error, Files, ProtocolError};
use gnunet_crypto::Hash256State;
use gnunet_datastore::backend::{Meta, SelectedValue};
use gnunet_native::filesystem::{
    FileIdentity, file_links, private_single_file_identity, validate_private_file,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    mem::DropGuard,
};

const STAGE_PREFIX: &[u8] = b".put-";
const UID_NAME_BYTES: usize = 16;

struct ObjectNames([u8; STAGE_PREFIX.len() + UID_NAME_BYTES]);

impl ObjectNames {
    fn new(uid: u64) -> Self {
        let mut bytes = [0; STAGE_PREFIX.len() + UID_NAME_BYTES];
        let (prefix, object) = bytes.split_at_mut(STAGE_PREFIX.len());
        prefix.copy_from_slice(STAGE_PREFIX);
        object.copy_from_slice(&object_name(uid));
        Self(bytes)
    }

    fn paths(&self) -> Result<(&OsStr, &OsStr), Error> {
        let staging = name_str(&self.0)?;
        Ok((
            OsStr::new(&staging[STAGE_PREFIX.len()..]),
            OsStr::new(staging),
        ))
    }
}

/// One original value file opened during store recovery.
///
/// Reading it verifies the value against the recorded SHA-256 digest and never
/// changes its metadata. It cannot outlive the recovery callback.
pub struct RecoveryRecord<'row> {
    row: &'row Stored,
    file: File,
    value_bytes: usize,
}

impl SelectedValue for RecoveryRecord<'_> {
    type Error = Error;

    fn metadata(&self) -> Meta {
        self.row.meta
    }

    fn value_bytes(&self) -> usize {
        self.value_bytes
    }

    fn read(self, output: &mut [u8]) -> Result<(), Error> {
        check_destination(self.row.len, output)?;
        read_verified(self.file, &self.row.digest, output)
    }
}

impl Files {
    pub(in super::super) fn recovery_record<'row>(
        &self,
        row: &'row Stored,
    ) -> Result<RecoveryRecord<'row>, Error> {
        Ok(RecoveryRecord {
            row,
            file: self.object(row.meta.uid, row.len)?,
            value_bytes: row.value_bytes()?,
        })
    }
    pub(in super::super) fn put_object(&mut self, uid: u64, value: &[u8]) -> Result<(), Error> {
        // The transaction has proved this UID has no live index row. Retire
        // interrupted publications before reserving the same names again.
        let names = ObjectNames::new(uid);
        self.retire_unreferenced(&names)?;
        let (name, staging) = names.paths()?;
        self.dirty(true);
        let stage = self
            .values
            .create_private_file(staging)
            .map_err(|e| Error::io("value-stage-create", e))?;
        let mut stage = DropGuard::new(stage, |file| {
            let _cleanup = self.values.remove_file(staging, &file);
        });
        for chunk in value.chunks(8192) {
            stage
                .write_all(chunk)
                .map_err(|e| Error::io("value-write", e))?;
        }
        stage.sync_all().map_err(|e| Error::io("value-sync", e))?;
        let identity =
            private_single_file_identity(&stage).map_err(|e| Error::io("value-stage-kind", e))?;
        // From the first naming request onward, the UID owns any residue,
        // including an uncertain link or unlink. Do not retry in Drop.
        let stage = DropGuard::dismiss(stage);
        self.values
            .link_file_from(&self.values, staging, &stage, name)
            .map_err(|e| Error::io("value-link", e))?;
        self.values
            .remove_file(staging, &stage)
            .map_err(|e| Error::io("value-stage-retire", e))?;
        // Both namespace changes precede one barrier and the WAL append.
        self.sync_names()?;
        let installed = self.object(uid, value.len() as u64)?;
        if FileIdentity::of(&installed).map_err(|e| Error::io("installed-value-metadata", e))?
            != identity
        {
            return Err(Error::protocol(
                "installed-value-authority",
                ProtocolError::Conflict,
            ));
        }
        Ok(())
    }
    pub(in super::super) fn read_object(
        &self,
        uid: u64,
        length: u64,
        digest: &[u8; 32],
        output: &mut [u8],
    ) -> Result<(), Error> {
        check_destination(length, output)?;
        read_verified(self.object(uid, length)?, digest, output)
    }
    pub(in super::super) fn equals_object(
        &self,
        uid: u64,
        value: &[u8],
        digest: &[u8; 32],
    ) -> Result<bool, Error> {
        let mut file = self.object(uid, value.len() as u64)?;
        let mut scratch = [0; 8192];
        let mut hash = Hash256State::new();
        let mut equal = true;
        for chunk in value.chunks(scratch.len()) {
            file.read_exact(&mut scratch[..chunk.len()])
                .map_err(|e| Error::io("value-compare", e))?;
            hash.update(&scratch[..chunk.len()]);
            equal &= scratch[..chunk.len()] == *chunk;
        }
        if hash.finish() != *digest {
            return Err(Error::protocol(
                "value-compare-checksum",
                ProtocolError::Authentication,
            ));
        }
        Ok(equal)
    }
    fn object(&self, uid: u64, length: u64) -> Result<File, Error> {
        let name = object_name(uid);
        let file = self
            .values
            .open_file(OsStr::new(name_str(&name)?))
            .map_err(|e| Error::io("value-open", e))?;
        private_single_file_identity(&file).map_err(|e| Error::io("value-metadata", e))?;
        if file
            .metadata()
            .map_err(|e| Error::io("value-size", e))?
            .len()
            != length
        {
            return Err(Error::protocol("value-shape", ProtocolError::Malformed));
        }
        Ok(file)
    }
    pub(in super::super) fn remove_object(&mut self, uid: u64) -> Result<(), Error> {
        self.remove_unreferenced(uid).map(|_| ())
    }
    pub(super) fn remove_unreferenced(&mut self, uid: u64) -> Result<usize, Error> {
        self.retire_unreferenced(&ObjectNames::new(uid))
    }

    fn retire_unreferenced(&mut self, names: &ObjectNames) -> Result<usize, Error> {
        let (name, staging) = names.paths()?;
        let mut removed = 0;
        match self.values.open_file(staging) {
            Ok(file) => {
                validate_private_file(&file).map_err(|e| Error::io("staged-value-kind", e))?;
                match file_links(&file).map_err(|e| Error::io("staged-value-links", e))? {
                    1 => {}
                    2 if self
                        .values
                        .same_file(name, &file)
                        .map_err(|e| Error::io("staged-value-selection", e))? => {}
                    _ => {
                        return Err(Error::protocol(
                            "staged-value-authority",
                            ProtocolError::Conflict,
                        ));
                    }
                }
                self.dirty(true);
                self.values
                    .remove_file(staging, &file)
                    .map_err(|e| Error::io("staged-value-remove", e))?;
                removed += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io("staged-value-open", e)),
        }
        let file = match self.values.open_file(name) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(removed),
            Err(e) => return Err(Error::io("orphan-open", e)),
        };
        private_single_file_identity(&file).map_err(|e| Error::io("orphan-kind", e))?;
        self.dirty(true);
        self.values
            .remove_file(name, &file)
            .map_err(|e| Error::io("orphan-remove", e))?;
        Ok(removed + 1)
    }
}

fn check_destination(length: u64, output: &[u8]) -> Result<(), Error> {
    if output.len() as u64 != length {
        return Err(Error::protocol("value-output", ProtocolError::Capacity));
    }
    Ok(())
}

fn read_verified(mut file: File, digest: &[u8; 32], output: &mut [u8]) -> Result<(), Error> {
    let mut hash = Hash256State::new();
    let result = (|| {
        for chunk in output.chunks_mut(8192) {
            file.read_exact(chunk)
                .map_err(|error| Error::io("value-read", error))?;
            hash.update(chunk);
        }
        if hash.finish() != *digest {
            return Err(Error::protocol(
                "value-checksum",
                ProtocolError::Authentication,
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        output.fill(0);
    }
    result
}

fn name_str(name: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(name).map_err(|_| Error::protocol("uid-name", ProtocolError::Malformed))
}
fn object_name(uid: u64) -> [u8; UID_NAME_BYTES] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = [0; UID_NAME_BYTES];
    for (position, byte) in name.iter_mut().enumerate() {
        *byte = HEX[((uid >> ((UID_NAME_BYTES - 1 - position) * 4)) & 15) as usize];
    }
    name
}
pub(super) fn parse_object(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != UID_NAME_BYTES {
        return None;
    }
    let mut uid = 0_u64;
    for byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        uid = uid * 16 + u64::from(digit);
    }
    (uid != 0).then_some(uid)
}

pub(super) fn parse_staged_object(bytes: &[u8]) -> Option<u64> {
    parse_object(bytes.strip_prefix(STAGE_PREFIX)?)
}
