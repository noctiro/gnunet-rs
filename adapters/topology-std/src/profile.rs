use crate::{Lifetime, Limits, validate_duration};
use gnunet_config::Configuration;
use gnunet_hello::SignatureProfile;
use gnunet_pils::Profile;
use std::{error::Error, time::Duration};

type Failure = Box<dyn Error>;
const SECTION: &[u8] = b"topology-rust";
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(SECTION, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn duration(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Failure> {
    let n = c
        .get_optional_time(SECTION, key)?
        .unwrap_or(u64::try_from(default.as_micros())?);
    let duration = Duration::from_micros(n);
    validate_duration(duration)?;
    Ok(duration)
}

impl Lifetime {
    /// Read the standalone daemon lifetime. Embedded owners do not use this setting.
    pub fn configured(c: &Configuration) -> Result<Self, Failure> {
        duration(c, b"DAEMON_LIFETIME", Duration::from_secs(365 * 86400)).map(Self::Finite)
    }
}

impl Limits {
    /// Read standalone policy for the configured local and remote sources.
    pub fn configured(c: &Configuration) -> Result<Self, Failure> {
        let pils_profile =
            Profile::configured(c.get(b"PILS", b"PROFILE"), c.get(SECTION, b"PILS_PROFILE"))?;
        let profile = discovery(c)?.unwrap_or_else(|| pils_profile.hello());
        Self::read(c, pils_profile, profile)
    }

    /// Read finite policy for embedded sources whose identity and discovery profiles are resolved.
    /// Explicit TOPOLOGY overrides must agree with the node's selections.
    pub fn for_node(
        c: &Configuration,
        identity: Profile,
        remote: SignatureProfile,
    ) -> Result<Self, Failure> {
        for label in [c.get(b"PILS", b"PROFILE"), c.get(SECTION, b"PILS_PROFILE")]
            .into_iter()
            .flatten()
        {
            if Profile::from_label(label)? != identity {
                return Err(gnunet_types::Error::Conflict.into());
            }
        }
        if discovery(c)?.is_some_and(|profile| profile != remote) {
            return Err(gnunet_types::Error::Conflict.into());
        }
        Self::read(c, identity, remote)
    }

    fn read(
        c: &Configuration,
        pils_profile: Profile,
        profile: SignatureProfile,
    ) -> Result<Self, Failure> {
        let mut limits = Self {
            pils_profile,
            profile,
            ..Self::default()
        };
        limits.core.target = c
            .get_optional_number(b"topology", b"TARGET-CONNECTION-COUNT")?
            .map(usize::try_from)
            .transpose()?
            .unwrap_or(16);
        limits.core.peers = number(c, b"MAX_PEERS", limits.core.peers)?;
        limits.core.hello_bytes = number(c, b"HELLO_BYTES", limits.core.hello_bytes)?;
        limits.core.frame_bytes = number(c, b"HELLO_FRAME_BYTES", limits.core.frame_bytes)?;
        limits.hello.maximum_input_bytes = limits.core.frame_bytes;
        limits.hello.maximum_address_bytes =
            number(c, b"ADDRESS_BYTES", limits.hello.maximum_address_bytes)?;
        limits.hello.maximum_addresses =
            number(c, b"MAX_ADDRESSES", limits.hello.maximum_addresses)?;
        limits.incoming = number(c, b"INCOMING_HELLOS", limits.incoming)?;
        limits.io_slice = number(c, b"IO_SLICE_BYTES", limits.io_slice)?;
        limits.operation = duration(c, b"OPERATION_LIFETIME", limits.operation)?;
        limits.grace = duration(c, b"RETIREMENT_GRACE", limits.grace)?;
        limits.source_lifetime = duration(c, b"SOURCE_LIFETIME", limits.source_lifetime)?;
        limits.tick = duration(c, b"TICK_INTERVAL", limits.tick)?;
        limits.core_order = match c.get(SECTION, b"CORE_CLASS_ORDER").unwrap_or(b"native") {
            b"native" => limits.core_order,
            b"little" => crate::core::ClassOrder::Little,
            b"big" => crate::core::ClassOrder::Big,
            _ => return Err("CORE_CLASS_ORDER must be native/little/big".into()),
        };
        limits.validate()?;
        Ok(limits)
    }
}

fn discovery(c: &Configuration) -> Result<Option<SignatureProfile>, gnunet_types::Error> {
    c.get(SECTION, b"HELLO_PROFILE")
        .map(SignatureProfile::from_label)
        .transpose()
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn local_pils_profile_is_not_reconstructed_from_remote_hello_policy() -> Result<(), Failure> {
        let mut config = Configuration::default();
        config.set_value(b"PILS", b"PROFILE", Some(b"lsd0014-text"))?;
        let limits = Limits::configured(&config)?;
        assert_eq!(limits.pils_profile, Profile::Lsd0014Text);
        assert_eq!(limits.profile, SignatureProfile::DeterministicPidDerivation);
        config.set_value(SECTION, b"HELLO_PROFILE", Some(b"reference029"))?;
        let remote = Limits::configured(&config)?;
        assert_eq!(remote.pils_profile, Profile::Lsd0014Text);
        assert_eq!(remote.profile, SignatureProfile::Gnunet029);
        config.set_value(SECTION, b"PILS_PROFILE", Some(b"deterministic"))?;
        assert!(Limits::configured(&config).is_err());
        config.set_value(SECTION, b"PILS_PROFILE", None)?;
        config.set_value(b"PILS", b"PROFILE", Some(b"unknown"))?;
        assert!(Limits::configured(&config).is_err());
        Ok(())
    }
}
