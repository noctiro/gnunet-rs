//! Official UDP communicator payload encryption and explicit public prefixes.
//!
//! Source GCM uses empty AAD. KID/enc prefixes are outside GCM and must never be
//! silently added to AAD. Key-cache selection/credit/replay and the initial
//! Elligator KEM plus identity confirmation remain the protocol owner's duties.
use crate::{Prk, aead::Payload, gcm::Aes256Gcm, session};
use gnunet_types::Error;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// UDPBox/InitialKX common prefix width: selector32 then tag16.
pub const PREFIX_BYTES: usize = 48;
/// Encrypted UDPConfirmation width in the current standard byte-field profile:
/// peer32, signature64 and monotonic-timeBE64. It is not a signature check.
pub const CONFIRMATION_BYTES: usize = 104;

/// A UDP body cipher for a serial selected by the protocol owner.
///
/// This derives only the key and nonce. Any BOX selector must be matched by
/// the caller; the official GCM payload does not authenticate the prefix.
pub struct PayloadKey {
    cipher: Aes256Gcm,
    nonce: [u8; 12],
    serial: u32,
}

impl PayloadKey {
    /// Derive the official key and nonce for this master and serial.
    pub fn derive(master: &Prk, serial: u32) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0; 32]);
        let mut nonce = [0; 12];
        session::udp_key_iv(master, serial, &mut key, &mut nonce)?;
        Ok(Self {
            cipher: Aes256Gcm::from_bytes(*key),
            nonce,
            serial,
        })
    }

    /// Seal the supplied body with the official empty AAD.
    /// The caller owns serial allocation and nonce uniqueness.
    pub fn seal(&self, payload: Payload<'_, '_>) -> Result<[u8; 16], Error> {
        self.cipher.seal_payload(&self.nonce, &[], payload)
    }

    /// Verify the body tag before writing plaintext. Authentication failure
    /// erases the destination and does not grant or consume replay authority.
    pub fn open<'output>(
        &self,
        payload: Payload<'_, 'output>,
        tag: &[u8; 16],
    ) -> Result<&'output mut [u8], Error> {
        self.cipher.open_payload(&self.nonce, &[], payload, tag)
    }
}

/// One derived UDP body cipher and its BOX selector.
/// The caller owns serial allocation and ACK/replay admission.
pub struct DatagramKey {
    payload: PayloadKey,
    kid: [u8; 32],
}
impl DatagramKey {
    /// Exact original get_iv_key/get_kid, with serialBE32 and nonce12. Serial0
    /// is the initial KX payload; acknowledged BOX serials start at1.
    pub fn derive(master: &Prk, serial: u32) -> Result<Self, Error> {
        Ok(Self {
            payload: PayloadKey::derive(master, serial)?,
            kid: session::udp_key_id(master, serial)?,
        })
    }
    /// Public key-cache selector. It is outside GCM's authenticated data.
    #[must_use]
    pub const fn kid(&self) -> &[u8; 32] {
        &self.kid
    }
    /// Public derived nonce; it is12 bytes in the pinned source.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 12] {
        &self.payload.nonce
    }
    /// Serial used for derivation. It is not carried directly in the datagram.
    #[must_use]
    pub const fn serial(&self) -> u32 {
        self.payload.serial
    }
    /// Encrypt the entire explicit confirmation/rekey/message/padding body.
    /// The caller supplies exactly the plaintext bytes and source-empty AAD is
    /// selected here. No random padding or application message is synthesized.
    pub fn seal_body(&self, bytes: &mut [u8]) -> Result<[u8; 16], Error> {
        self.payload.seal(Payload::in_place(bytes))
    }
    /// Check the complete encrypted body before releasing plaintext. This does
    /// not authenticate a peer/enc/KID or commit any replay/ACK window.
    pub fn open_body(&self, bytes: &mut [u8], tag: &[u8; 16]) -> Result<(), Error> {
        self.payload.open(Payload::in_place(bytes), tag).map(|_| ())
    }
    /// Emit the official KID32||tag16||ciphertext BOX layout. Nonzero serial and
    /// nonempty body are required; the full UDP receive path only classifies
    /// lengths greater than48 as BOX candidates. ACK credit is caller authority.
    pub fn seal_box(&self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if self.serial() == 0 || plaintext.is_empty() {
            return Err(Error::InvalidInput);
        }
        let needed = PREFIX_BYTES
            .checked_add(plaintext.len())
            .ok_or(Error::Overflow)?;
        let (header, body) = out
            .get_mut(..needed)
            .and_then(|packet| packet.split_first_chunk_mut::<PREFIX_BYTES>())
            .ok_or(Error::Capacity)?;
        self.seal_box_payload(header, Payload::separate(plaintext, body)?)?;
        Ok(needed)
    }
    /// Seal the nonempty body already stored after the BOX prefix in `packet`.
    /// The exact body becomes ciphertext and the prefix receives its KID and
    /// tag. This operation grants no ACK credit or native delivery authority.
    ///
    /// # Errors
    /// Refuses serial zero, a missing body, or a body outside the GCM bound.
    pub fn seal_box_in_place(&self, packet: &mut [u8]) -> Result<(), Error> {
        if self.serial() == 0 || packet.len() <= PREFIX_BYTES {
            return Err(Error::InvalidInput);
        }
        let (header, body) = packet
            .split_first_chunk_mut::<PREFIX_BYTES>()
            .ok_or(Error::InvalidInput)?;
        self.seal_box_payload(header, Payload::in_place(body))
    }

    fn seal_box_payload(
        &self,
        header: &mut [u8; PREFIX_BYTES],
        payload: Payload<'_, '_>,
    ) -> Result<(), Error> {
        let tag = self.payload.seal(payload)?;
        header[..32].copy_from_slice(&self.kid);
        header[32..].copy_from_slice(&tag);
        Ok(())
    }
    /// Open a BOX only after matching this exact expected key-cache selector.
    /// This separate selector check models cache routing, not invented GCM AAD.
    /// A mismatched KID or tag erases the plaintext range; basic refusal is atomic.
    pub fn open_box(&self, packet: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if self.serial() == 0 {
            return Err(Error::InvalidInput);
        }
        let view = BoxView::parse(packet)?;
        let n = view.ciphertext.len();
        let output = out.get_mut(..n).ok_or(Error::Capacity)?;
        if !bool::from(view.kid.ct_eq(&self.kid)) {
            crate::gcm::preflight(n, 0)?;
            output.zeroize();
            return Err(Error::Authentication);
        }
        self.payload
            .open(Payload::separate(view.ciphertext, output)?, view.tag)?;
        Ok(n)
    }
    /// Emit initial enc32||tag16||ciphertext using serial0. This only protects an
    /// already prepared opaque confirmation/payload/padding body. The caller
    /// must obtain the real Elligator shared secret and valid sender signature;
    /// successful encryption alone is not a complete authenticated handshake.
    pub fn seal_initial_payload(
        &self,
        enc: &[u8; 32],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.serial() != 0 || plaintext.len() < CONFIRMATION_BYTES {
            return Err(Error::InvalidInput);
        }
        let needed = PREFIX_BYTES
            .checked_add(plaintext.len())
            .ok_or(Error::Overflow)?;
        let (header, body) = out
            .get_mut(..needed)
            .and_then(|packet| packet.split_first_chunk_mut::<PREFIX_BYTES>())
            .ok_or(Error::Capacity)?;
        let tag = self.payload.seal(Payload::separate(plaintext, body)?)?;
        header[..32].copy_from_slice(enc);
        header[32..].copy_from_slice(&tag);
        Ok(needed)
    }
    /// Open an initial encrypted payload using an explicitly selected master.
    /// The returned public enc is still unauthenticated by GCM. Source derives
    /// the master from that enc first, then separately verifies purpose-signed
    /// sender/receiver/enc/time. Neither operation is faked by this function.
    pub fn open_initial_payload<'a>(
        &self,
        packet: &'a [u8],
        out: &mut [u8],
    ) -> Result<(&'a [u8; 32], usize), Error> {
        if self.serial() != 0 {
            return Err(Error::InvalidInput);
        }
        let view = InitialView::parse(packet)?;
        let n = view.ciphertext.len();
        let output = out.get_mut(..n).ok_or(Error::Capacity)?;
        self.payload
            .open(Payload::separate(view.ciphertext, output)?, view.tag)?;
        Ok((view.enc, n))
    }
}
/// Borrowed UDPBox prefix; successful parsing is not KID/AEAD admission.
pub struct BoxView<'a> {
    /// Public external key-cache selector32.
    pub kid: &'a [u8; 32],
    /// Detached GCM tag16.
    pub tag: &'a [u8; 16],
    /// Entire encrypted body, including any encrypted padding/rekey.
    pub ciphertext: &'a [u8],
}
impl<'a> BoxView<'a> {
    /// Mirror the source BOX candidate width (>48); routing still belongs to
    /// the caller because KX uses the same prefix width with different meaning.
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        if packet.len() <= PREFIX_BYTES {
            return Err(Error::Truncated);
        }
        Ok(Self {
            kid: packet[..32].try_into().map_err(|_| Error::Truncated)?,
            tag: packet[32..PREFIX_BYTES]
                .try_into()
                .map_err(|_| Error::Truncated)?,
            ciphertext: &packet[PREFIX_BYTES..],
        })
    }
}
/// Borrowed initial KX prefix; this does not decode Elligator or verify identity.
pub struct InitialView<'a> {
    /// Public Elligator encapsulation whose interpretation belongs to KEM.
    pub enc: &'a [u8; 32],
    /// Detached GCM tag16.
    pub tag: &'a [u8; 16],
    /// Encrypted confirmation and following message/padding bytes.
    pub ciphertext: &'a [u8],
}
impl<'a> InitialView<'a> {
    /// Require the exact source minimum:48-byte prefix plus104 confirmation.
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        if packet.len() < PREFIX_BYTES + CONFIRMATION_BYTES {
            return Err(Error::Truncated);
        }
        Ok(Self {
            enc: packet[..32].try_into().map_err(|_| Error::Truncated)?,
            tag: packet[32..PREFIX_BYTES]
                .try_into()
                .map_err(|_| Error::Truncated)?,
            ciphertext: &packet[PREFIX_BYTES..],
        })
    }
}
