//! Explicit signing policy and the zeroizing key bytes needed by snapshots.

use crate::{
    Error,
    oidc::{Signer, equal},
    output::copy,
};
use gnunet_oidc_signing_host::{Hs512, Limits, Rsa};
use gnunet_types::Error as Fault;
use std::fmt;
use zeroize::Zeroizing;

/// Explicit signer selection for a private OIDC store. A recovered store
/// imports its original key and never generates a replacement on failure.
pub enum KeySource {
    /// Generate RSA only when creating a new store.
    Rs256 {
        /// Configured RSA modulus width.
        bits: usize,
        /// Bounds on key and signature operations.
        limits: Limits,
    },
    /// Use an explicitly configured HMAC secret.
    Hs512 {
        /// Opaque owned secret, erased on release.
        secret: Zeroizing<Vec<u8>>,
        /// Bounds on key and signature operations.
        limits: Limits,
    },
}

impl KeySource {
    pub(super) fn tag(&self) -> u8 {
        match self {
            Self::Rs256 { .. } => 1,
            Self::Hs512 { .. } => 2,
        }
    }

    pub(super) fn key_limit(&self) -> usize {
        match self {
            Self::Rs256 { limits, .. } | Self::Hs512 { limits, .. } => limits.key_bytes,
        }
    }
}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcKeySource([REDACTED])")
    }
}

pub(super) struct Material {
    pub(super) tag: u8,
    pub(super) key: Zeroizing<Vec<u8>>,
}

impl Material {
    pub(super) fn fresh(source: &KeySource) -> Result<(Signer, Self), Error> {
        let tag = source.tag();
        match source {
            KeySource::Rs256 { bits, limits } => {
                let key = Rsa::generate(*bits, *limits)?;
                let material = Self {
                    tag,
                    key: key.export_pkcs8()?,
                };
                Ok((Signer::Rs256(key), material))
            }
            KeySource::Hs512 { secret, limits } => Ok((
                Signer::Hs512(Hs512::new(secret, *limits)?),
                Self {
                    tag,
                    key: copy(secret)?,
                },
            )),
        }
    }

    pub(super) fn signer(&self, source: &KeySource) -> Result<Signer, Fault> {
        if self.tag != source.tag() {
            return Err(Fault::Conflict);
        }
        match source {
            KeySource::Rs256 { bits, limits } => {
                let key = Rsa::from_pkcs8(&self.key, *limits)?;
                if key.signature_bytes().checked_mul(8) != Some(*bits) {
                    return Err(Fault::Conflict);
                }
                Ok(Signer::Rs256(key))
            }
            KeySource::Hs512 { secret, limits } => {
                if !equal(secret, &self.key) {
                    return Err(Fault::Authentication);
                }
                Ok(Signer::Hs512(Hs512::new(&self.key, *limits)?))
            }
        }
    }
}
