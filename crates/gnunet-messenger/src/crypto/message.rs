//! Real short-message hashing, explicit entropy padding, HPKE PRIVATE and
//! XChaCha20Poly1305 SECRET. Plaintext stays in caller-selected erased storage.
use super::{AeadKey, EcdhePublic, EcdheSecret, Entropy, Error, group::HPKE_INFO, signature};
use crate::{SensitiveBuffer, wire};
use gnunet_session_crypto::{aead, hpke};
use gnunet_types::Error as Fault;
use subtle::ConstantTimeEq;
use wire::{
    PublicKey, SensitiveBytes,
    body::Body,
    envelope::{self, Kind},
    message::{Message, Short, ShortProfiles},
    padding,
    profile::Profile,
};
mod seal;
pub use seal::{PrivateSeal, SecretSeal};

/// Exact official PRIVATE/transcript eligibility: INVITE/TEXT/FILE/TICKET/
/// TRANSCRIPT/TAG/TALK. Service kinds and nested PRIVATE/SECRET are excluded by
/// is_service_message; epoch SECRET wrapping has its own caller state policy.
pub const fn permits_private(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::INVITE
            | Kind::TEXT
            | Kind::FILE
            | Kind::TICKET
            | Kind::TRANSCRIPT
            | Kind::TAG
            | Kind::TALK
    )
}
// Any encrypted/transcript body produced here must fit a real packed peer
// message with its signed header and minimum footer, rather than rely on C's
// u16 truncation at the final65524 bucket.
fn outer_fits(body_len: usize) -> Result<(), Error> {
    let required = body_len
        .checked_add(envelope::HEADER_LEN)
        .and_then(|n| n.checked_add(padding::MIN_PADDING))
        .ok_or(Fault::Overflow)?;
    if required > envelope::MAX_PADDED_MESSAGE_BYTES {
        return Err(Fault::TooLarge.into());
    }
    Ok(())
}
impl<const N: usize> SensitiveBuffer<N> {
    /// Hash and pad an eligible short message, then seal it in place into a
    /// PRIVATE body. An admitted failure erases the buffer. The resulting
    /// ciphertext still needs an outer signature and room admission.
    pub fn seal_private(
        &mut self,
        recipient: EcdhePublic,
        body: Body<'_>,
        profile: Profile,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        self.seal_private_profiled(recipient, body, ShortProfiles::same(profile), entropy)
    }
    /// Seal the real original short using explicit body and padding encoders.
    /// This does not normalize an existing signed body or reuse a relay footer.
    pub fn seal_private_profiled(
        &mut self,
        recipient: EcdhePublic,
        body: Body<'_>,
        profiles: ShortProfiles,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let seal = PrivateSeal::new(recipient, body, profiles)?;
        self.replace_exact(seal.encoded_len(), |output| seal.encode(output, entropy))
    }
    /// Authenticate/decrypt exact official PRIVATE with info="messenger" and
    /// empty AAD, then check the carried short hash before releasing a view.
    /// Caller authorizes the recipient and verifies the original outer signer.
    pub fn open_private<'a>(
        &'a mut self,
        message: Message<'_>,
        recipient: &EcdheSecret,
        profile: Profile,
    ) -> Result<signature::HashCheckedShort<'a>, Error> {
        self.open_private_with_profiles(message, recipient, profile, profile)
    }
    /// Actual original plaintext body/padding profiles; neither is the relay
    /// outer-padding decoder. AEAD and carried short hash remain mandatory.
    pub fn open_private_with_profiles<'a>(
        &'a mut self,
        message: Message<'_>,
        recipient: &EcdheSecret,
        body_profile: Profile,
        padding_profile: Profile,
    ) -> Result<signature::HashCheckedShort<'a>, Error> {
        let Body::Private { data } = message.body() else {
            return Err(Fault::InvalidInput.into());
        };
        body_profile.validate()?;
        padding_profile.validate()?;
        let n = data
            .len()
            .checked_sub(wire::keys::HPKE_OVERHEAD)
            .ok_or(Fault::Truncated)?;
        if n < envelope::SHORT_PREFIX {
            return Err(Fault::Truncated.into());
        }
        self.open_short(n, body_profile, padding_profile, |output| {
            Ok(hpke::open_oneshot(
                recipient,
                HPKE_INFO,
                &[],
                data.expose(),
                output,
            )?)
        })
    }
    /// Actually hash/pad/encrypt one body into the complete raw SECRET body:
    /// identifier32/nonce24/mac16/ciphertext. New nonce and filler come only from
    /// the caller's entropy. Padding and encryption reuse the output buffer.
    /// State must authorize the selected epoch identifier.
    pub fn seal_secret(
        &mut self,
        identifier: &[u8; 32],
        key: &AeadKey,
        body: Body<'_>,
        profile: Profile,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        self.seal_secret_profiled(identifier, key, body, ShortProfiles::same(profile), entropy)
    }
    /// Seal the real original short using explicit body and padding encoders.
    /// This does not normalize an existing signed body or reuse a relay footer.
    pub fn seal_secret_profiled(
        &mut self,
        identifier: &[u8; 32],
        key: &AeadKey,
        body: Body<'_>,
        profiles: ShortProfiles,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let seal = SecretSeal::new(identifier, key, body, profiles)?;
        self.replace_exact(seal.encoded_len(), |output| seal.encode(output, entropy))
    }
    /// Check the original expected epoch identifier, actual AEAD tag and carried
    /// short hash before publishing decrypted fields. Empty AAD follows C; the
    /// outer signature/state must bind the public identifier and sender context.
    pub fn open_secret<'a>(
        &'a mut self,
        message: Message<'_>,
        expected_identifier: &[u8; 32],
        key: &AeadKey,
        profile: Profile,
    ) -> Result<signature::HashCheckedShort<'a>, Error> {
        self.open_secret_with_profiles(message, expected_identifier, key, profile, profile)
    }
    /// Actual original plaintext body/padding profiles; neither is the relay
    /// outer-padding decoder. AEAD and carried short hash remain mandatory.
    pub fn open_secret_with_profiles<'a>(
        &'a mut self,
        message: Message<'_>,
        expected_identifier: &[u8; 32],
        key: &AeadKey,
        body_profile: Profile,
        padding_profile: Profile,
    ) -> Result<signature::HashCheckedShort<'a>, Error> {
        let Body::Secret {
            identifier,
            nonce,
            mac,
            data,
        } = message.body()
        else {
            return Err(Fault::InvalidInput.into());
        };
        body_profile.validate()?;
        padding_profile.validate()?;
        if data.len() < envelope::SHORT_PREFIX {
            return Err(Fault::Truncated.into());
        }
        if !bool::from(identifier.ct_eq(expected_identifier)) {
            return Err(Fault::Authentication.into());
        }
        self.open_short(data.len(), body_profile, padding_profile, |output| {
            let payload = aead::Payload::separate(data.expose(), output)?;
            Ok(aead::open_xchacha(&key.0, nonce, &[], payload, mac)?.len())
        })
    }
    // Validate once without returning a borrow, allowing error erasure. The
    // final cheap body view is reparsed without a second SHA512/ciphertext copy.
    // Both actual encrypted producers always pad their short payload; require
    // that footer rather than ambiguously guessing an unpadded binary suffix.
    fn open_short(
        &mut self,
        len: usize,
        body_profile: Profile,
        padding_profile: Profile,
        open: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<signature::HashCheckedShort<'_>, Error> {
        self.replace_exact(len, |output| -> Result<_, Error> {
            let written = open(output)?;
            if written != output.len() {
                return Err(Fault::Conflict.into());
            }
            signature::decode_short_with_profiles(
                output,
                body_profile,
                padding_profile,
                padding::Decode::Required,
            )?;
            Ok(written)
        })?;
        let short = Short::decode_with_profiles(
            self.expose(),
            body_profile,
            padding_profile,
            padding::Decode::Required,
        )?;
        Ok(signature::HashCheckedShort { short })
    }
    /// Create an exact outgoing TRANSCRIPT body, including real hashed unpadded
    /// short bytes. original_hash identifies the linked sent message; its link,
    /// recipient and sender remain an actual room/history authorization concern.
    pub fn encode_transcript(
        &mut self,
        original_hash: &[u8; 64],
        recipient: PublicKey<'_>,
        body: Body<'_>,
        profile: Profile,
    ) -> Result<(), Error> {
        if !permits_private(body.kind()) {
            return Err(Fault::InvalidInput.into());
        }
        let pad = padding::Encode::Absent;
        let short_len = wire::message::short_encoded_len(body, profile, pad)?;
        let recipient_key = recipient.as_bytes();
        let prefix_len = original_hash.len() + recipient_key.len();
        let len = prefix_len.checked_add(short_len).ok_or(Fault::Overflow)?;
        outer_fits(len)?;
        self.replace_exact(len, |output| {
            let (prefix, short) = output.split_at_mut(prefix_len);
            let written = signature::encode_hashed_short(body, profile, pad, short)?;
            let (hash, key) = prefix.split_at_mut(original_hash.len());
            hash.copy_from_slice(original_hash);
            key.copy_from_slice(recipient_key);
            Ok(prefix_len + written)
        })
    }
}
/// Read the actual TRANSCRIPT short payload with real hash verification. It is
/// plaintext; this is not a decryption or proof that the linked message exists.
/// The actual transcript producer emits an unpadded short payload, so meaningful
/// binary/text suffixes are preserved instead of C's ambiguous footer heuristic.
pub fn read_transcript(
    message: Message<'_>,
    profile: Profile,
) -> Result<signature::HashCheckedShort<'_>, Error> {
    let Body::Transcript { data, .. } = message.body() else {
        return Err(Fault::InvalidInput.into());
    };
    signature::decode_short(data.expose(), profile, padding::Decode::Absent)
}
/// Borrow an encoded PRIVATE owner for the original body codec, without an
/// extra ciphertext copy. This view itself carries no cryptographic proof.
pub fn private_body<const N: usize>(owner: &SensitiveBuffer<N>) -> Body<'_> {
    Body::Private {
        data: SensitiveBytes::new(owner.expose()),
    }
}

#[cfg(test)]
mod tests;
