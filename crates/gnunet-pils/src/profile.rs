//! Agreement on HELLO coverage and contextual identity semantics.
use gnunet_hello::SignatureProfile;
use gnunet_types::Error;

/// The actual current source and the published work-in-progress specification differ.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Profile {
    /// Normal v0.29.1: empty address hash, source's ephemeral-key HKDF label.
    #[default]
    Reference029,
    /// Official conditional build: canonical address hash, source's ephemeral label.
    ReferenceDeterministic,
    /// LSD0014 July2025 text: contextual label. Its published vector disagrees;
    /// it matches ReferenceDeterministic instead. No automatic fallback is used.
    Lsd0014Text,
}
impl Profile {
    /// Select explicit identity-derivation semantics. Official normal and
    /// conditional builds remain distinct from the published contextual-label
    /// text; failed verification never changes this selection.
    pub fn from_label(label: &[u8]) -> Result<Self, Error> {
        match label {
            b"reference029" | b"reference-0.29.1" => Ok(Self::Reference029),
            b"deterministic" | b"reference-deterministic" => Ok(Self::ReferenceDeterministic),
            b"lsd0014-text" => Ok(Self::Lsd0014Text),
            _ => Err(Error::InvalidInput),
        }
    }
    /// Resolve a node-wide choice and an optional explicit source-local choice.
    /// Conflicting choices fail before any identity or native operation exists.
    /// An absent selection keeps the official normal-build default.
    pub fn configured(global: Option<&[u8]>, local: Option<&[u8]>) -> Result<Self, Error> {
        let global = global.map(Self::from_label).transpose()?;
        let local = local.map(Self::from_label).transpose()?;
        match (global, local) {
            (Some(global), Some(local)) if global != local => Err(Error::Conflict),
            (Some(profile), _) | (_, Some(profile)) => Ok(profile),
            (None, None) => Ok(Self::default()),
        }
    }
    /// Canonical label for this derivation profile in GNUnet configuration.
    #[must_use]
    pub const fn configuration_label(self) -> &'static [u8] {
        match self {
            Self::Reference029 => b"reference029",
            Self::ReferenceDeterministic => b"reference-deterministic",
            Self::Lsd0014Text => b"lsd0014-text",
        }
    }
    /// HELLO address coverage used by this one selected profile.
    #[must_use]
    pub const fn hello(self) -> SignatureProfile {
        match self {
            Self::Reference029 => SignatureProfile::Gnunet029,
            _ => SignatureProfile::DeterministicPidDerivation,
        }
    }
    #[cfg(feature = "derivation")]
    pub(super) fn label(self) -> &'static [u8] {
        match self {
            Self::Lsd0014Text => b"gnunet-pils-contextual-peer-key",
            _ => b"gnunet-pils-ephemeral-peer-key",
        }
    }
}
