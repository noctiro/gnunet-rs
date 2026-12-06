//! Preparation and in-place encoding of the official encrypted body formats.

use super::{
    AeadKey, EcdhePublic, Entropy, Error, HPKE_INFO, outer_fits, permits_private, signature,
};
use crate::{buffer::write_exact, wire};
use gnunet_session_crypto::{aead, hpke};
use gnunet_types::Error as Fault;
use wire::{
    body::{Body, SECRET_PREFIX_LEN},
    message::ShortProfiles,
    padding,
    profile::Profile,
};

// Size once for admission. Padding entropy goes directly into the short frame.
pub(super) struct PaddedShort<'a> {
    body: Body<'a>,
    profile: Profile,
    body_end: usize,
    len: usize,
    footer: [u8; 2],
}

impl<'a> PaddedShort<'a> {
    pub(super) fn new(
        body: Body<'a>,
        profiles: ShortProfiles,
        overhead: usize,
    ) -> Result<Self, Error> {
        let body_end =
            wire::message::short_encoded_len(body, profiles.body, padding::Encode::Absent)?;
        let len = padding::rounded_length(body_end, overhead, profiles.body)?
            .checked_sub(overhead)
            .ok_or(Fault::Overflow)?;
        let count = len.checked_sub(body_end).ok_or(Fault::Overflow)?;
        if count < padding::MIN_PADDING {
            return Err(Fault::InvalidInput.into());
        }
        let footer = profiles
            .padding
            .endian
            .write_u16(u16::try_from(count).map_err(|_| Fault::TooLarge)?);
        Ok(Self {
            body,
            profile: profiles.body,
            body_end,
            len,
            footer,
        })
    }

    pub(super) fn encode(
        &self,
        output: &mut [u8],
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let output = output.get_mut(..self.len).ok_or(Fault::Capacity)?;
        let (message, padding) = output.split_at_mut(self.body_end);
        let written = wire::message::encode_short(
            &[0; 64],
            self.body,
            self.profile,
            padding::Encode::Absent,
            message,
        )?;
        if written != message.len() {
            return Err(Fault::Conflict.into());
        }
        let (marker_and_noise, footer) = padding.split_at_mut(padding.len() - self.footer.len());
        marker_and_noise[0] = 0;
        let noise = &mut marker_and_noise[1..];
        if !noise.is_empty() {
            entropy.fill(noise).map_err(|_| Fault::Entropy)?;
        }
        footer.copy_from_slice(&self.footer);
        signature::write_short_hash(output)
    }
}
/// A checked PRIVATE encoding sized before allocating its final body storage.
pub struct PrivateSeal<'a> {
    recipient: EcdhePublic,
    plain: PaddedShort<'a>,
    len: usize,
}

impl<'a> PrivateSeal<'a> {
    /// Validate the short body and layouts and determine the sealed body size.
    pub fn new(
        recipient: EcdhePublic,
        body: Body<'a>,
        profiles: ShortProfiles,
    ) -> Result<Self, Error> {
        profiles.validate()?;
        if !permits_private(body.kind()) {
            return Err(Fault::InvalidInput.into());
        }
        let plain = PaddedShort::new(body, profiles, wire::keys::HPKE_OVERHEAD)?;
        let len = plain
            .len
            .checked_add(wire::keys::HPKE_OVERHEAD)
            .ok_or(Fault::Overflow)?;
        outer_fits(len)?;
        Ok(Self {
            recipient,
            plain,
            len,
        })
    }

    /// Exact number of bytes written to the PRIVATE body.
    pub const fn encoded_len(&self) -> usize {
        self.len
    }

    /// Encode and seal into the final body allocation. A wrong-sized slice is
    /// unchanged; a failure after writing starts erases the output.
    pub fn seal_into(self, output: &mut [u8], entropy: &mut impl Entropy) -> Result<(), Error> {
        if output.len() != self.len {
            return Err(Fault::InvalidInput.into());
        }
        write_exact(output, |output| self.encode(output, entropy))
    }

    pub(super) fn encode(
        self,
        output: &mut [u8],
        entropy: &mut impl Entropy,
    ) -> Result<usize, Error> {
        self.plain
            .encode(&mut output[hpke::ENCAPSULATION_BYTES..], entropy)?;
        let lengths = hpke::seal_oneshot_in_place(
            self.recipient,
            HPKE_INFO,
            &[],
            output,
            self.plain.len,
            entropy,
        )?;
        Ok(lengths.total_written)
    }
}

/// A sized SECRET body bound to its identifier and borrowed encryption key.
pub struct SecretSeal<'a> {
    identifier: &'a [u8; 32],
    key: &'a AeadKey,
    plain: PaddedShort<'a>,
    len: usize,
}

impl<'a> SecretSeal<'a> {
    /// Validate the body and layouts and determine the sealed body size.
    /// The caller selects and authorizes the room key and identifier.
    pub fn new(
        identifier: &'a [u8; 32],
        key: &'a AeadKey,
        body: Body<'a>,
        profiles: ShortProfiles,
    ) -> Result<Self, Error> {
        profiles.validate()?;
        let plain = PaddedShort::new(body, profiles, 0)?;
        let len = plain
            .len
            .checked_add(SECRET_PREFIX_LEN)
            .ok_or(Fault::Overflow)?;
        outer_fits(len)?;
        Ok(Self {
            identifier,
            key,
            plain,
            len,
        })
    }

    /// Exact number of bytes written to the SECRET body.
    pub const fn encoded_len(&self) -> usize {
        self.len
    }

    /// Seal directly into an exact-sized destination. A size refusal leaves
    /// the destination unchanged; an admitted failure erases it.
    pub fn seal_into(self, output: &mut [u8], entropy: &mut impl Entropy) -> Result<(), Error> {
        if output.len() != self.len {
            return Err(Fault::InvalidInput.into());
        }
        write_exact(output, |output| self.encode(output, entropy))
    }

    pub(super) fn encode(
        self,
        output: &mut [u8],
        entropy: &mut impl Entropy,
    ) -> Result<usize, Error> {
        let mut nonce = [0; 24];
        entropy.fill(&mut nonce).map_err(|_| Fault::Entropy)?;
        let (prefix, ciphertext) = output.split_at_mut(SECRET_PREFIX_LEN);
        self.plain.encode(ciphertext, entropy)?;
        let mac = aead::xchacha20poly1305_seal(&self.key.0, &nonce, &[], ciphertext)?;
        let (id_field, rest) = prefix.split_at_mut(self.identifier.len());
        let (nonce_field, mac_field) = rest.split_at_mut(nonce.len());
        id_field.copy_from_slice(self.identifier);
        nonce_field.copy_from_slice(&nonce);
        mac_field.copy_from_slice(&mac);
        Ok(output.len())
    }
}
