//! Validation signing authority selected before the runtime is opened.

#[cfg(feature = "local-key")]
use crate::Error;
use gnunet_pils::client as pc;
use gnunet_pils_host::client::Client;
use gnunet_transport::{PeerId, Signer, signing::ValidationMode};
use gnunet_types::Error as ProtocolError;
#[cfg(feature = "local-key")]
use {gnunet_pils::ActiveIdentity, std::path::PathBuf};

/// Explicit authorization to read an existing IKM and match it to a PILS announcement.
#[cfg(feature = "local-key")]
pub struct LocalKeyCapability {
    /// Existing persisted raw32 IKM, never created by this runtime.
    pub ikm_file: PathBuf,
}

#[cfg(feature = "local-key")]
pub(super) struct LocalKey {
    capability: LocalKeyCapability,
    retry_at: u64,
}

#[cfg(feature = "local-key")]
impl LocalKey {
    const RETRY_MICROS: u64 = 1_000_000;

    fn retry_at(&self, client: &Client<'_>) -> Option<u64> {
        (client.identity().is_some() && client.local_key_status() != pc::LocalKeyStatus::Matched)
            .then_some(self.retry_at)
    }

    fn refresh(
        &mut self,
        client: &mut Client<'_>,
        now: u64,
        mismatches: &mut u64,
    ) -> Result<(), Error> {
        if self
            .retry_at(client)
            .is_some_and(|retry_at| now >= retry_at)
        {
            let master = gnunet_pils_host::identity::load_existing(&self.capability.ikm_file)?
                .into_master_key();
            let status = client.enable_local_key(master)?;
            self.retry_at = now.saturating_add(Self::RETRY_MICROS);
            if status == pc::LocalKeyStatus::Mismatch {
                *mismatches = mismatches.saturating_add(1);
            }
        }
        Ok(())
    }
}

pub(super) enum Mode {
    Service,
    #[cfg(feature = "local-key")]
    Local(LocalKey),
}

impl Mode {
    #[cfg(feature = "local-key")]
    pub(super) fn local(capability: LocalKeyCapability) -> Self {
        Self::Local(LocalKey {
            capability,
            retry_at: 0,
        })
    }

    pub(super) const fn uses_service(&self) -> bool {
        matches!(self, Self::Service)
    }

    #[cfg(feature = "local-key")]
    pub(super) fn refresh(
        &mut self,
        client: &mut Client<'_>,
        now: u64,
        mismatches: &mut u64,
    ) -> Result<(), Error> {
        match self {
            Self::Service => Ok(()),
            Self::Local(key) => key.refresh(client, now, mismatches),
        }
    }

    pub(super) fn retry_at(&self, client: &Client<'_>) -> Option<u64> {
        match self {
            Self::Service => {
                let _ = client;
                None
            }
            #[cfg(feature = "local-key")]
            Self::Local(key) => key.retry_at(client),
        }
    }

    pub(super) fn validation<'key, 'id>(
        &self,
        identity: &'key pc::Identity<'id>,
        client: &'key Client<'id>,
        count: &'key mut u64,
    ) -> Result<Validation<'key, 'id>, ProtocolError> {
        #[cfg(not(feature = "local-key"))]
        let _ = (client, count);
        #[cfg(feature = "local-key")]
        let local = match self {
            Self::Service => None,
            Self::Local(_) => Some((client.local_key().ok_or(ProtocolError::NotReady)?, count)),
        };
        Ok(Validation {
            identity,
            #[cfg(feature = "local-key")]
            local,
        })
    }
}

pub(super) struct Validation<'key, 'id> {
    identity: &'key pc::Identity<'id>,
    #[cfg(feature = "local-key")]
    local: Option<(&'key ActiveIdentity, &'key mut u64)>,
}

impl Signer for Validation<'_, '_> {
    fn identity(&self) -> PeerId {
        PeerId(*self.identity.peer().as_bytes())
    }

    fn sign_validation(&mut self, region: &[u8; 48]) -> Result<[u8; 64], ProtocolError> {
        #[cfg(feature = "local-key")]
        if let Some((key, count)) = &mut self.local {
            if key.public_key() != self.identity.peer() {
                return Err(ProtocolError::Authentication);
            }
            let signature = *key.sign(region)?.as_bytes();
            **count = count.saturating_add(1);
            return Ok(signature);
        }
        let _ = region;
        Err(ProtocolError::NotReady)
    }

    fn validation_mode(&self) -> ValidationMode {
        #[cfg(feature = "local-key")]
        if self.local.is_some() {
            return ValidationMode::Immediate;
        }
        ValidationMode::Deferred
    }
}
