//! Issue one activation grant for the supervised child.
use super::{DOMAIN, LENGTH, SID_BYTES, SIGNED};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_native::socket_activation::BootstrapGrant;
use std::io;
use zeroize::Zeroizing;

pub(in super::super) struct Signer(EddsaPrivateKey);

impl Signer {
    pub(in super::super) fn generate() -> io::Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        gnunet_native::entropy::fill(seed.as_mut())?;
        Ok(Self(EddsaPrivateKey::from_seed(*seed)))
    }

    pub(in super::super) fn verifying_key(&self) -> [u8; 32] {
        *self.0.public_key().as_bytes()
    }

    pub(in super::super) fn seal(self, grant: BootstrapGrant) -> io::Result<SignedGrant> {
        self.frame(
            grant.recipient_pid(),
            grant.target_handle(),
            grant.publisher().as_bytes(),
        )
    }

    fn frame(self, recipient: u32, handle: u64, publisher: &[u8]) -> io::Result<SignedGrant> {
        if recipient == 0 || handle == 0 || publisher.is_empty() || publisher.len() > SID_BYTES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut frame = [0; LENGTH];
        let (body, signature) = frame.split_at_mut(SIGNED);
        let (domain, payload) = body.split_at_mut(DOMAIN.len());
        domain.copy_from_slice(DOMAIN);
        payload[..4].copy_from_slice(&recipient.to_le_bytes());
        payload[4..12].copy_from_slice(&handle.to_le_bytes());
        payload[12] = publisher.len() as u8;
        payload[13..13 + publisher.len()].copy_from_slice(publisher);
        signature.copy_from_slice(self.0.sign_raw(body).as_bytes());
        Ok(SignedGrant(frame))
    }
}

pub(in super::super) struct SignedGrant([u8; LENGTH]);

impl SignedGrant {
    pub(in super::super) fn bytes(&self) -> &[u8; LENGTH] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::super::Verifier;
    use super::*;
    use gnunet_eddsa::EddsaPublicKey;

    #[test]
    fn grant_binds_the_exact_launch_recipient_and_capability() -> io::Result<()> {
        let signer = Signer(EddsaPrivateKey::from_seed([0x21; 32]));
        let key = signer.verifying_key();
        let verify = || Verifier(EddsaPublicKey::from_bytes(key));
        let signed = signer.frame(23, 57, b"publisher")?;
        if verify().verify(signed.bytes(), 23)? != (57, &b"publisher"[..])
            || verify().verify(signed.bytes(), 24).is_ok()
        {
            return Err(io::Error::other("recipient or capability lost"));
        }
        let mut tampered = *signed.bytes();
        tampered[DOMAIN.len() + 4] ^= 1;
        if verify().verify(&tampered, 23).is_ok()
            || Verifier(EddsaPublicKey::from_bytes([0; 32]))
                .verify(signed.bytes(), 23)
                .is_ok()
        {
            return Err(io::Error::other("unauthenticated activation capability"));
        }
        Ok(())
    }
}
