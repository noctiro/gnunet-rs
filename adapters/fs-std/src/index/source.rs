//! Validation and block reads through the original source descriptor.
use super::{Error, OnDemand, ProtocolError, Resolved};
use gnunet_crypto::Hash512State;
use gnunet_fs::content::{self, BLOCK_BYTES, TAG_BYTES};
use gnunet_native::filesystem::FileInfo;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

pub(super) fn info(file: &File) -> io::Result<FileInfo> {
    crate::input::file_info(file)
}
pub(super) fn named_info(path: &Path) -> io::Result<FileInfo> {
    // INDEX_START permits ordinary symlinks. Compare a fresh resolved original
    // handle with the one hashed; a nofollow observation would reject valid IPC.
    info(&crate::input::open(path)?)
}
#[cfg(unix)]
pub(super) fn identifiers(file: &File, before: FileInfo, device: u64, inode: u64) -> bool {
    use gnunet_native::filesystem::FileIdentityParts;
    let FileIdentityParts::Unix {
        inode: original, ..
    } = before.identity.parts()
    else {
        return false;
    };
    (device != 0 || inode != 0)
        && inode == original
        && nix::sys::statvfs::fstatvfs(file)
            .is_ok_and(|v| u128::from(v.filesystem_id()) == u128::from(device))
}
#[cfg(windows)]
pub(super) fn identifiers(_: &File, _: FileInfo, _: u64, _: u64) -> bool {
    // A Windows 128-bit file ID cannot be represented by the Unix wire fields.
    // Use the official whole-file hash path, without fabricating identifiers.
    false
}

pub(super) fn whole_file_hash(
    file: &mut File,
    bytes: u64,
    keep_going: &mut impl FnMut(u64) -> bool,
) -> Result<[u8; 64], Error> {
    let chunk = bytes.min(BLOCK_BYTES as u64) as usize;
    let mut scratch = Zeroizing::new(Vec::new());
    scratch
        .try_reserve_exact(chunk)
        .map_err(|_| ProtocolError::Capacity)?;
    scratch.resize(chunk, 0);
    let mut hash = Hash512State::new();
    let mut read = 0;
    while read < bytes {
        let amount = (bytes - read).min(chunk as u64) as usize;
        file.read_exact(&mut scratch[..amount])?;
        hash.update(&scratch[..amount]);
        read += amount as u64;
        if !keep_going(read) {
            return Err(ProtocolError::Cancelled.into());
        }
    }
    loop {
        let mut extra = Zeroizing::new([0]);
        match file.read(extra.as_mut()) {
            Ok(0) => return Ok(hash.finish()),
            Ok(_) => return Err(Error::SourceChanged),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// One bounded read from a held source, sized before reserving output storage.
pub(super) struct Block {
    file: File,
    before: FileInfo,
    record: OnDemand,
    plaintext_bytes: usize,
}

impl Block {
    pub(super) fn open(path: &Path, record: OnDemand, max_file_bytes: u64) -> Result<Self, Error> {
        let mut file = crate::input::open(path)?;
        let before = info(&file)?;
        if before.bytes > max_file_bytes {
            return Err(ProtocolError::TooLarge.into());
        }
        file.seek(SeekFrom::Start(record.offset))?;
        let plaintext_bytes = before
            .bytes
            .saturating_sub(record.offset)
            .min(BLOCK_BYTES as u64);
        Ok(Self {
            file,
            before,
            record,
            plaintext_bytes: plaintext_bytes as usize,
        })
    }

    pub(super) fn encoded_len(&self) -> usize {
        self.plaintext_bytes + TAG_BYTES
    }

    pub(super) fn write<'a>(
        mut self,
        query: &[u8; 64],
        output: &'a mut [u8],
    ) -> Result<Resolved<'a>, Error> {
        let target = output
            .get_mut(..self.encoded_len())
            .ok_or(ProtocolError::Capacity)?;
        let result = (|| {
            self.file
                .read_exact(&mut target[..self.plaintext_bytes])
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::UnexpectedEof {
                        Error::SourceChanged
                    } else {
                        Error::Io(error)
                    }
                })?;
            if info(&self.file)? != self.before {
                return Err(Error::SourceChanged);
            }
            let key = content::encode_data_in_place(target, self.plaintext_bytes)?.key();
            if key.query != *query {
                return Err(Error::BlockMismatch);
            }
            Ok(key)
        })();
        match result {
            Ok(key) => Ok(Resolved {
                bytes: target,
                key,
                source: self.record,
            }),
            Err(error) => {
                target.zeroize();
                Err(error)
            }
        }
    }
}
