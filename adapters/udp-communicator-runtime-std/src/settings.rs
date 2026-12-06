//! Configuration-only selection. No key, state, socket or interface is opened here.
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_udp_communicator_core::send::Policy;
use std::{
    error::Error,
    path::{Path, PathBuf},
    time::Duration,
};
type Cause = Box<dyn Error>;
pub(super) const SECTION: &[u8] = b"communicator-udp";
const RUST: &[u8] = b"communicator-udp-rust";
pub(super) struct Settings {
    pub directory: PathBuf,
    pub ikm: PathBuf,
    pub transmit: Policy,
    pub peers: usize,
    pub endpoints: usize,
    pub startup_micros: u64,
    pub disable_broadcast: bool,
    /// Selected PILS identity/HELLO profile; UDP rekey policy is independent.
    pub identity_profile: gnunet_pils::Profile,
}
fn number(config: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    if config.get(RUST, key).is_none() {
        return Ok(default);
    }
    let n = usize::try_from(config.get_number(RUST, key)?)?;
    if !(1..=4096).contains(&n) {
        return Err("UDP peer/endpoint resource limit must be 1..=4096".into());
    }
    Ok(n)
}
impl Settings {
    pub(super) fn parse(config: &Configuration) -> Result<Self, Cause> {
        Self::parse_with(config, || configured_paths(config))
    }

    pub(super) fn parse_embedded(
        config: &Configuration,
        private_key: &Path,
        replay_directory: &Path,
    ) -> Result<Self, Cause> {
        if !private_key.is_absolute() || private_key.file_name().is_none() {
            return Err("embedded UDP requires an absolute peer key file path".into());
        }
        Self::parse_with(config, || {
            Ok((private_key.to_path_buf(), replay_directory.to_path_buf()))
        })
    }

    fn parse_with(
        config: &Configuration,
        paths: impl FnOnce() -> Result<(PathBuf, PathBuf), Cause>,
    ) -> Result<Self, Cause> {
        let identity_profile = gnunet_pils::Profile::configured(
            config.get(b"PILS", b"PROFILE"),
            config.get(RUST, b"PILS_PROFILE"),
        )?;
        let mut transmit = Policy::default();
        if let Some(timeout) = config.get_optional_time(RUST, b"ACK_TIMEOUT")? {
            if timeout == 0
                || timeout == u64::MAX
                || tokio::time::Instant::now()
                    .checked_add(Duration::from_micros(timeout))
                    .is_none()
            {
                return Err("ACK_TIMEOUT must be finite, positive and representable".into());
            }
            transmit.acknowledgement_timeout_us = timeout;
        }
        if let Some(interval) = config.get_optional_time(SECTION, b"REKEY_INTERVAL")? {
            transmit.rekey_after_us = interval;
        }
        if let Some(bytes) = config.get_optional_size(SECTION, b"REKEY_MAX_BYTES")? {
            if bytes == 0 {
                return Err("REKEY_MAX_BYTES must be positive".into());
            }
            transmit.maximum_secret_bytes = bytes;
            transmit.rekey_after_bytes = u64::try_from(u128::from(bytes) * 7 / 10)?;
        }
        let (ikm, directory) = paths()?;
        if !directory.is_absolute()
            || directory.file_name().is_none()
            || directory == ikm
            || directory.starts_with(&ikm)
            || ikm.starts_with(&directory)
        {
            return Err("UDP state must be an independent absolute Rust-owned directory".into());
        }
        let startup_micros = config
            .get_optional_time(RUST, b"STARTUP_TIMEOUT")?
            .unwrap_or(60_000_000);
        if startup_micros == 0 || startup_micros == u64::MAX {
            return Err("STARTUP_TIMEOUT must be finite and positive".into());
        }
        Ok(Self {
            directory,
            ikm,
            transmit,
            peers: number(config, b"MAX_PEERS", 64)?,
            endpoints: number(config, b"MAX_ENDPOINTS", 128)?,
            startup_micros,
            identity_profile,
            disable_broadcast: config.get(SECTION, b"DISABLE_BROADCAST").is_some()
                && config.get_yesno(SECTION, b"DISABLE_BROADCAST")?,
        })
    }
}

fn configured_paths(config: &Configuration) -> Result<(PathBuf, PathBuf), Cause> {
    let key = config.get_filename(b"peer", b"PRIVATE_KEY", &ProcessEnvironment)?;
    let directory = if config.get(RUST, b"STATE_DIRECTORY").is_some() {
        config.get_filename(RUST, b"STATE_DIRECTORY", &ProcessEnvironment)?
    } else {
        let raw = b"$GNUNET_DATA_HOME/udp-rust-state";
        let expanded = config.expand_dollar(raw, &ProcessEnvironment)?;
        if expanded == raw {
            return Err("set GNUNET_DATA_HOME or [communicator-udp-rust] STATE_DIRECTORY".into());
        }
        config.expand_filename(&expanded, &ProcessEnvironment)?
    };
    Ok((key, directory))
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    fn configuration() -> Result<Configuration, Cause> {
        let mut config = Configuration::default();
        let directory = std::env::temp_dir().join("gnunet-udp-settings");
        let key = directory.join("peer.key");
        let state = directory.join("state");
        config.set_value(SECTION, b"BINDTO", Some(b"127.0.0.1:0"))?;
        config.set_value(
            b"peer",
            b"PRIVATE_KEY",
            Some(
                key.to_str()
                    .ok_or("temporary key path is not UTF-8")?
                    .as_bytes(),
            ),
        )?;
        config.set_value(
            RUST,
            b"STATE_DIRECTORY",
            Some(
                state
                    .to_str()
                    .ok_or("temporary state path is not UTF-8")?
                    .as_bytes(),
            ),
        )?;
        Ok(config)
    }
    #[test]
    fn acknowledgement_timeout_is_explicit_finite_local_policy() -> Result<(), Cause> {
        let mut config = configuration()?;
        config.set_value(RUST, b"ACK_TIMEOUT", Some(b"2 s"))?;
        let parsed = Settings::parse(&config)?;
        if parsed.transmit.acknowledgement_timeout_us != 2_000_000 {
            return Err("configured ACK timeout did not reach the sender policy".into());
        }
        for invalid in [b"0 s".as_slice(), b"forever"] {
            config.set_value(RUST, b"ACK_TIMEOUT", Some(invalid))?;
            if Settings::parse(&config).is_ok() {
                return Err("non-finite ACK timeout was admitted".into());
            }
        }
        config.set_value(RUST, b"ACK_TIMEOUT", None)?;
        if Settings::parse(&config)?
            .transmit
            .acknowledgement_timeout_us
            != Policy::default().acknowledgement_timeout_us
        {
            return Err("default ACK timeout changed".into());
        }
        Ok(())
    }
    #[test]
    fn node_identity_profile_reaches_udp_client_settings_and_conflicts_fail_before_io()
    -> Result<(), Cause> {
        let mut config = configuration()?;
        config.set_value(SECTION, b"REKEY_MAX_BYTES", Some(b"999"))?;
        assert_eq!(
            Settings::parse(&config)?.identity_profile,
            gnunet_pils::Profile::Reference029
        );
        config.set_value(b"PILS", b"PROFILE", Some(b"deterministic"))?;
        let selected = Settings::parse(&config)?;
        assert_eq!(
            selected.identity_profile,
            gnunet_pils::Profile::ReferenceDeterministic
        );
        assert_eq!(selected.transmit.maximum_secret_bytes, 999);
        config.set_value(RUST, b"PILS_PROFILE", Some(b"reference029"))?;
        let failure = Settings::parse(&config)
            .err()
            .ok_or("incoherent UDP identity profile admitted")?;
        assert_eq!(
            failure.downcast_ref::<gnunet_types::Error>(),
            Some(&gnunet_types::Error::Conflict)
        );
        config.set_value(RUST, b"PILS_PROFILE", Some(b"deterministic"))?;
        assert_eq!(
            Settings::parse(&config)?.identity_profile,
            selected.identity_profile
        );
        Ok(())
    }
}
