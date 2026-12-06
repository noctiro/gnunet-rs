//! Derive a contextual seed from the configured peer master key.
#[cfg(feature = "active-identity")]
use crate::ActiveIdentity;
use crate::Profile;
use gnunet_session_crypto::hkdf_extract;
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

/// Persisted 32-byte initial key material. No Clone, Debug or raw export.
/// Storage belongs to the outer owner; constructing this type performs no I/O.
pub struct MasterKey(Zeroizing<[u8; 32]>);
impl From<Zeroizing<[u8; 32]>> for MasterKey {
    fn from(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(seed)
    }
}
impl MasterKey {
    /// Construct another purpose-specific key owner from an explicitly verified
    /// context. Callers must bind `hash` to a verified PILS announcement before
    /// publishing this key. The temporary seed owner is erased after the callback.
    pub fn with_active_seed<T>(
        &self,
        hash: &[u8; 64],
        profile: Profile,
        construct: impl FnOnce(&[u8; 32]) -> T,
    ) -> Result<T, Error> {
        let seed = self.derive_seed(hash, profile)?;
        Ok(construct(&seed))
    }
    /// Import the persisted seed and erase this local input copy.
    #[must_use]
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let key = Self(Zeroizing::new(seed));
        seed.zeroize();
        key
    }
    fn derive_seed(&self, hash: &[u8; 64], profile: Profile) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        hkdf_extract(hash, &[self.0.as_ref()]).expand(&[profile.label()], seed.as_mut())?;
        Ok(seed)
    }
    /// Construct fresh purpose-specific key owners under the chosen context.
    #[cfg(feature = "active-identity")]
    pub fn derive(&self, hash: &[u8; 64], profile: Profile) -> Result<ActiveIdentity, Error> {
        let seed = self.derive_seed(hash, profile)?;
        Ok(ActiveIdentity::from_active_seed(&seed))
    }
}
