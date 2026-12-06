//! One native activation offer bound to its original supervised launch.

use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use std::io;
#[cfg(feature = "supervisor")]
mod signing;
#[cfg(feature = "supervisor")]
pub(super) use signing::{SignedGrant, Signer};

const DOMAIN: &[u8] = b"GNUNET-RS/activation/grant/v1\0";
const SID_BYTES: usize = 68;
const PAYLOAD: usize = 4 + 8 + 1 + SID_BYTES;
const SIGNED: usize = DOMAIN.len() + PAYLOAD;
const SIGNATURE: usize = 64;
pub(super) const LENGTH: usize = SIGNED + SIGNATURE;

pub(super) struct Verifier(EddsaPublicKey);

impl Verifier {
    pub(super) fn parse(hex: &str) -> io::Result<Self> {
        if hex.len() != 64 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut key = [0; 32];
        for (byte, &[high, low]) in key.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            *byte = (digit(high)? << 4) | digit(low)?;
        }
        Ok(Self(EddsaPublicKey::from_bytes(key)))
    }

    pub(super) fn verify(self, frame: &[u8; LENGTH], recipient: u32) -> io::Result<(usize, &[u8])> {
        let (body, signature) = frame.split_at(SIGNED);
        let signature = signature
            .first_chunk::<SIGNATURE>()
            .ok_or(io::ErrorKind::InvalidData)?;
        self.0
            .verify_message(body, &EddsaSignature::from_bytes(*signature))
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let payload = body
            .strip_prefix(DOMAIN)
            .ok_or(io::ErrorKind::InvalidData)?;
        if payload[..4] != recipient.to_le_bytes() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let raw = u64::from_le_bytes(
            payload[4..12]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let length = usize::from(payload[12]);
        if raw == 0 || length == 0 || length > SID_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (publisher, padding) = payload[13..].split_at(length);
        if padding.iter().any(|&byte| byte != 0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let handle = usize::try_from(raw).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok((handle, publisher))
    }
}

fn digit(byte: u8) -> io::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
