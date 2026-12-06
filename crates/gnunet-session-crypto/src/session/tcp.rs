//! TCP communicator keys, stream position and MAC ratchet.
use crate::Prk;
use aes::cipher::{KeyIvInit, StreamCipher};
use gnunet_hash::{hash512, hmac512_parts};
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

/// Official TCP communicator key32, AES counter16 and HMAC key64; erased on drop.
pub struct TcpMaterial {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) counter: Zeroizing<[u8; 16]>,
    pub(crate) hmac: Zeroizing<[u8; 64]>,
}
/// Exactly the TCP labels; no frame authentication or stream position is invented.
pub fn tcp_material(secret: &Prk) -> Result<TcpMaterial, Error> {
    let mut key = Zeroizing::new([0; 32]);
    let mut counter = Zeroizing::new([0; 16]);
    let mut hmac = Zeroizing::new([0; 64]);
    let expand = secret.prepare();
    expand.expand(&[b"gnunet-communicator-tcp-key"], key.as_mut())?;
    expand.expand(&[b"gnunet-communicator-tcp-ctr"], counter.as_mut())?;
    expand.expand(&[b"gnunet-communicator-hmac"], hmac.as_mut())?;
    Ok(TcpMaterial { key, counter, hmac })
}
/// Persistent official TCP AES256CTR position and its independent HMAC key.
pub struct TcpStream {
    cipher: ctr::Ctr128BE<aes::Aes256>,
    hmac: Zeroizing<[u8; 64]>,
}
impl TcpMaterial {
    /// Transfer the keys into one persistent stream; secret material is erased
    /// when this owner and its cipher state are dropped.
    #[must_use]
    pub fn into_stream(self) -> TcpStream {
        TcpStream {
            cipher: ctr::Ctr128BE::<aes::Aes256>::new((&*self.key).into(), (&*self.counter).into()),
            hmac: self.hmac,
        }
    }
}
impl TcpStream {
    /// Encrypt/decrypt the next ordered stream bytes, retaining partial blocks.
    /// Counter exhaustion erases the rejected range; no protocol frame is added.
    pub fn crypt(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.cipher.try_apply_keystream(bytes).map_err(|_| {
            bytes.zeroize();
            Error::TooLarge
        })
    }

    /// Encrypt or decrypt the next ordered bytes directly into their destination.
    ///
    /// # Errors
    /// Unequal lengths leave the destination and stream position unchanged.
    /// Counter exhaustion erases the rejected destination range.
    pub fn crypt_into(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if input.len() != output.len() {
            return Err(Error::InvalidInput);
        }
        self.cipher
            .try_apply_keystream_b2b(input, output)
            .map_err(|_| {
                output.zeroize();
                Error::TooLarge
            })
    }

    /// Official TCP calculate_hmac: truncate SHA512 HMAC to32 bytes, then
    /// replace the sole64-byte MAC key with SHA512(oldkey). The old owner is
    /// erased at replacement; no initial key copy is kept after ratcheting.
    #[must_use]
    pub fn hmac_ratchet(&mut self, parts: &[&[u8]]) -> [u8; 32] {
        let full = hmac512_parts(self.hmac.as_ref(), parts);
        let mut tag = [0; 32];
        tag.copy_from_slice(&full[..32]);
        self.hmac = Zeroizing::new(hash512(self.hmac.as_ref()));
        tag
    }
    /// Standard HMAC-SHA512 with the official derived64-byte key.
    #[must_use]
    pub fn hmac(&self, parts: &[&[u8]]) -> [u8; 64] {
        *hmac512_parts(self.hmac.as_ref(), parts)
    }
}
#[cfg(test)]
mod tcp_ratchet_tests {
    //! The persistent cipher owns only its current source MAC key.
    use super::*;
    #[test]
    fn ratchet_replaces_the_single_key_and_truncates_each_full_mac() -> Result<(), Error> {
        let secret = Prk::from_bytes([42; 32]);
        let mut stream = tcp_material(&secret)?.into_stream();
        let original = Zeroizing::new(*stream.hmac);
        let full = hmac512_parts(original.as_ref(), &[b"message"]);
        let tag = stream.hmac_ratchet(&[b"mes", b"sage"]);
        assert_eq!(&tag, &full[..32]);
        let next = Zeroizing::new(hash512(original.as_ref()));
        assert_eq!(stream.hmac.as_ref(), next.as_ref());
        let full = hmac512_parts(next.as_ref(), &[b"next"]);
        assert_eq!(&stream.hmac_ratchet(&[b"next"]), &full[..32]);
        assert_eq!(stream.hmac.as_ref(), hash512(next.as_ref()));
        Ok(())
    }
}
