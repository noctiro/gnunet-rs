//! Bounded versioned envelope codec; no platform or service interpretation.
mod reader;
mod stream;

use super::{Body, Failure, HEADER, Limits, Namespace, failure, os};
#[cfg(target_os = "freebsd")]
use gnunet_crypto::Hash256State;
use gnunet_crypto::hash512_parts;
#[cfg(target_os = "freebsd")]
use gnunet_native::filesystem::PrivateFileSnapshot;
use gnunet_native::filesystem::{Directory, private_data_file_info};
use gnunet_types::Error;
pub use reader::RecoveryBody;
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
};
use zeroize::Zeroizing;

const PREFIX: usize = 24;
const CHUNK_BYTES: usize = 8192;

#[derive(Default)]
struct ReadbackDigest {
    #[cfg(target_os = "freebsd")]
    state: Hash256State,
}

impl ReadbackDigest {
    fn update(&mut self, bytes: &[u8]) {
        #[cfg(target_os = "freebsd")]
        self.state.update(bytes);
        #[cfg(not(target_os = "freebsd"))]
        let _ = bytes;
    }
}

pub(super) struct Header {
    generation: NonZeroU64,
    len: usize,
    bytes: [u8; HEADER],
}

impl Header {
    pub(super) fn read(
        file: &mut File,
        namespace: Namespace,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let len = file.metadata().map_err(|e| os("image-size", e))?.len();
        if len < HEADER as u64 || len > limits.body_bytes as u64 + HEADER as u64 {
            return Err(failure("image-size", Error::Storage, None));
        }
        let mut bytes = [0; HEADER];
        file.read_exact(&mut bytes)
            .map_err(|e| os("image-header", e))?;
        let generation = u64::from_be_bytes(
            bytes[8..16]
                .try_into()
                .map_err(|_| failure("image-header", Error::Storage, None))?,
        );
        let body_len = u64::from_be_bytes(
            bytes[16..PREFIX]
                .try_into()
                .map_err(|_| failure("image-header", Error::Storage, None))?,
        );
        if &bytes[..8] != namespace.magic() || body_len != len - HEADER as u64 {
            return Err(failure("image-format", Error::Storage, None));
        }
        Ok(Self {
            generation: NonZeroU64::new(generation)
                .ok_or_else(|| failure("image-format", Error::Storage, None))?,
            len: body_len as usize,
            bytes,
        })
    }

    pub(super) const fn generation(&self) -> u64 {
        self.generation.get()
    }

    pub(super) const fn bytes(&self) -> &[u8; HEADER] {
        &self.bytes
    }

    pub(super) fn load(&self, file: &mut File) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut body = Zeroizing::new(Vec::new());
        body.try_reserve_exact(self.len)
            .map_err(|_| failure("load-allocation", Error::Capacity, None))?;
        body.resize(self.len, 0);
        file.read_exact(&mut body)
            .map_err(|e| os("image-body", e))?;
        self.verify_checksum(hash512_parts(&[&self.bytes[..PREFIX], &body]))?;
        Ok(body)
    }

    fn verify_checksum(&self, actual: [u8; 64]) -> Result<(), Failure> {
        if actual != self.bytes[PREFIX..] {
            return Err(failure("image-checksum", Error::Storage, None));
        }
        Ok(())
    }
}

/// Decode from the synced original and verify the checksum recorded in the
/// header selected before sync. The decoder result stays private until the
/// complete readback passes, even when the decoder stops early.
pub(super) fn decode<T>(
    directory: &Directory,
    name: &OsStr,
    file: &mut File,
    header: &Header,
    decode: impl FnOnce(&mut RecoveryBody<'_>) -> T,
) -> Result<T, Failure> {
    readback(
        directory,
        name,
        file,
        header.bytes(),
        header.len,
        |file, digest| {
            let mut body = RecoveryBody::new(
                file,
                &header.bytes[..PREFIX],
                header.len,
                header.generation,
                digest,
            );
            let decoded = decode(&mut body);
            header.verify_checksum(body.finish()?)?;
            Ok(decoded)
        },
    )
}

pub(super) fn write(
    file: &mut File,
    namespace: Namespace,
    generation: u64,
    body: &Body,
) -> Result<[u8; HEADER], Failure> {
    let mut head = [0; HEADER];
    head[..8].copy_from_slice(namespace.magic());
    head[8..16].copy_from_slice(&generation.to_be_bytes());
    head[16..PREFIX].copy_from_slice(&(body.len() as u64).to_be_bytes());
    if let Some(bytes) = body.contiguous() {
        let checksum = hash512_parts(&[&head[..PREFIX], bytes]);
        head[PREFIX..].copy_from_slice(&checksum);
        file.write_all(&head)
            .map_err(|error| os("write-header", error))?;
        file.write_all(bytes)
            .map_err(|error| os("write-body", error))?;
        return Ok(head);
    }

    // Only the private pending file can contain an unfinished header. Hash the
    // actual serialized bytes in one pass and fill the checksum before sealing.
    file.write_all(&head)
        .map_err(|error| os("write-header", error))?;
    let checksum =
        stream::encode(file, &head[..PREFIX], body).map_err(|error| os("write-body", error))?;
    head[PREFIX..].copy_from_slice(&checksum);
    file.seek(SeekFrom::Start(PREFIX as u64))
        .and_then(|_| file.write_all(&checksum))
        .map_err(|error| os("write-checksum", error))?;
    Ok(head)
}

/// Compare the exact prepared image through the retained original reader.
/// One bounded scratch buffer suffices even for the largest configured image.
pub(super) fn verify(
    directory: &Directory,
    name: &OsStr,
    file: &mut File,
    header: &[u8; HEADER],
    len: usize,
    write_expected: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<(), Failure> {
    readback(directory, name, file, header, len, |file, digest| {
        let mut readback = stream::Readback::new(file, len, digest);
        let compared = write_expected(&mut readback);
        if readback.mismatch() {
            return Err(failure("readback-mismatch", Error::Storage, None));
        }
        compared.map_err(|e| os("readback-body", e))?;
        if !readback.complete().map_err(|e| os("readback-body", e))? {
            return Err(failure("readback-mismatch", Error::Storage, None));
        }
        Ok(())
    })
}

fn readback<T>(
    directory: &Directory,
    name: &OsStr,
    file: &mut File,
    header: &[u8; HEADER],
    len: usize,
    check_body: impl FnOnce(&mut File, &mut ReadbackDigest) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let before = private_data_file_info(file).map_err(|e| os("readback-policy", e))?;
    if before.bytes != (HEADER + len) as u64 {
        return Err(failure("readback-mismatch", Error::Storage, None));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| os("readback-seek", e))?;
    let mut observed = [0; HEADER];
    file.read_exact(&mut observed)
        .map_err(|e| os("readback-header", e))?;
    if &observed != header {
        return Err(failure("readback-mismatch", Error::Storage, None));
    }
    let mut digest = ReadbackDigest::default();
    digest.update(&observed);
    let result = check_body(file, &mut digest)?;
    let after = private_data_file_info(file).map_err(|e| os("readback-policy", e))?;
    #[cfg(not(target_os = "freebsd"))]
    let _ = (directory, name);
    if after != before {
        // Use the exact bytes already verified to confirm a FreeBSD ctime
        // advance with a fresh, stable readback from the same selected file.
        #[cfg(target_os = "freebsd")]
        PrivateFileSnapshot::with_sha256(before, digest.state.finish())
            .verify(directory, name, file)
            .map_err(|e| os("readback-drift", e))?;
        #[cfg(not(target_os = "freebsd"))]
        return Err(os(
            "readback-drift",
            std::io::Error::other(format!(
                "snapshot original metadata changed: before={before:?}, after={after:?}"
            )),
        ));
    }
    Ok(result)
}
