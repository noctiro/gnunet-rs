//! PROGRAM-specific settings layered over the shared communicator setup.
use super::Failure;
use crate::{Profile, configured::Configured};
use gnunet_config::{Configuration, ProcessEnvironment};

pub(super) struct Settings {
    pub configured: Configured,
    pub resolver: gnunet_resolver_broker::Limits,
}

impl Settings {
    pub fn read(config: &Configuration, profile: Profile) -> Result<Self, Failure> {
        let configured = Configured::read_standalone(config, profile, &ProcessEnvironment)?;
        let resolver = gnunet_resolver_broker::Limits {
            io_chunk_bytes: configured.limits.io_slice,
            ..gnunet_resolver_broker::Limits::default()
        };
        Ok(Self {
            configured,
            resolver,
        })
    }
}

pub(super) const fn binary(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Raw => b"gnunet-communicator-quic",
        Profile::Http3 => b"gnunet-communicator-http3",
    }
}
