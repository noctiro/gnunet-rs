//! Contextual signing and key exchange authority.
use gnunet_eddsa::{EddsaPrivateKey, EddsaPublicKey, EddsaSignature};
use gnunet_session_crypto::exchange::{EcdhePublic, EcdheSecret, kem_decapsulate};
use gnunet_types::Error;
use gnunet_wire::official::SignaturePurpose;
use zeroize::Zeroizing;

/// The current signing and exchange keys. Their borrows cannot outlive this owner.
pub struct ActiveIdentity {
    pub(super) signing: EddsaPrivateKey,
    exchange: EcdheSecret,
}
impl ActiveIdentity {
    /// Import an already selected active Ed25519 seed. The caller retains its
    /// original seed and has established which public identity it represents.
    #[must_use]
    pub fn from_active_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: EddsaPrivateKey::from_seed(*seed),
            exchange: EcdheSecret::from_eddsa_seed(*seed),
        }
    }
    /// Public identity; this is not proof of any remote connection.
    #[must_use]
    pub fn public_key(&self) -> EddsaPublicKey {
        self.signing.public_key()
    }
    /// Sign the exact complete purpose region, including its size and purpose.
    pub fn sign(&self, region: &[u8]) -> Result<EddsaSignature, Error> {
        let purpose = SignaturePurpose::decode(region.get(..8).ok_or(Error::Truncated)?)?;
        self.signing.sign(purpose.purpose(), region)
    }
    /// Legacy SHA512(X25519), erased when the returned owner is dropped.
    pub fn ecdh(&self, public: [u8; 32]) -> Result<Zeroizing<[u8; 64]>, Error> {
        Ok(self
            .exchange
            .exchange_hashed(EcdhePublic::from_bytes(public))?
            .into_secret_bytes())
    }
    /// RFC9180 DHKEM output, erased when the returned owner is dropped.
    pub fn decapsulate(&self, encapsulation: [u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        Ok(
            kem_decapsulate(&self.exchange, EcdhePublic::from_bytes(encapsulation))?
                .into_secret_bytes(),
        )
    }
}
