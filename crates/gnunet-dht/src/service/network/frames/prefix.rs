//! Owned split prefixes with an optional pending sender signature.

use alloc::vec::Vec;
use gnunet_crypto::{EddsaPublicKey, EddsaSignature};
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, dht::Path};

use super::super::{bytes, copy};
use crate::path;

pub(super) struct PathInput<'a> {
    digest: &'a [u8; 64],
    slot: PathSlot,
}

impl<'a> PathInput<'a> {
    pub(super) fn new(
        digest: &'a [u8; 64],
        expiration: AbsoluteTime,
        truncated: Option<&[u8; 32]>,
        put: Path<'_>,
        get: Path<'_>,
    ) -> Self {
        Self {
            digest,
            slot: PathSlot {
                expiration: expiration.as_micros(),
                has_predecessor: truncated.is_some() || !put.is_empty() || !get.is_empty(),
            },
        }
    }
}

#[derive(Clone, Copy)]
struct PathSlot {
    expiration: u64,
    has_predecessor: bool,
}

/// While signing is pending, the final signature slot holds the block digest.
/// Only the sealed prefix is available to the wire view.
pub(super) struct Prefix {
    bytes: Vec<u8>,
    signing: Option<PathSlot>,
}

impl Prefix {
    pub(super) fn encode(
        len: usize,
        path: Option<PathInput<'_>>,
        write: impl FnOnce(Option<&[u8; 64]>, &mut [u8]) -> Result<usize, Error>,
    ) -> Result<Self, Error> {
        let bytes = encode_wire(len, |bytes| {
            write(path.as_ref().map(|input| input.digest), bytes)
        })?;
        Ok(Self {
            bytes,
            signing: path.map(|input| input.slot),
        })
    }

    pub(super) fn try_duplicate(&self) -> Result<Self, Error> {
        Ok(Self {
            bytes: copy(&self.bytes)?,
            signing: self.signing,
        })
    }

    pub(super) fn needs_signature(&self) -> bool {
        self.signing.is_some()
    }

    pub(super) fn wire(&self) -> Option<&[u8]> {
        (!self.needs_signature()).then_some(self.bytes.as_slice())
    }

    pub(super) fn signing_material(
        &self,
        successor: &[u8; 32],
    ) -> Result<[u8; path::SIGNED_LEN], Error> {
        let slot = self.signing.as_ref().ok_or(Error::Conflict)?;
        let (route, digest) = self
            .bytes
            .split_last_chunk::<64>()
            .ok_or(Error::InvalidInput)?;
        // Both wire layouts end with the last path entry's signer or the
        // truncated boundary directly before the signature slot.
        let predecessor = if slot.has_predecessor {
            route.last_chunk::<32>().ok_or(Error::InvalidInput)?
        } else {
            &[0; 32]
        };
        Ok(path::region(
            digest,
            slot.expiration,
            predecessor,
            successor,
        ))
    }

    pub(super) fn seal(
        &mut self,
        sender: EddsaPublicKey,
        successor: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        sender.verify(
            path::PURPOSE,
            &self.signing_material(successor)?,
            &EddsaSignature::from_bytes(*signature),
        )?;
        *self
            .bytes
            .last_chunk_mut::<64>()
            .ok_or(Error::InvalidInput)? = *signature;
        self.signing = None;
        Ok(())
    }
}

pub(super) fn encode_wire(
    len: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<Vec<u8>, Error> {
    let mut wire = bytes(len)?;
    if write(&mut wire)? != len {
        return Err(Error::InvalidInput);
    }
    Ok(wire)
}
