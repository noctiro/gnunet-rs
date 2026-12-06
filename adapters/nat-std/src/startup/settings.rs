//! Configuration for native listeners, service bounds and provider composition.
#[cfg(feature = "service")]
use crate::settings::Reversal;
use crate::{
    Failure,
    server::{self, Mode},
};
use gnunet_config::Configuration;
use gnunet_service_runtime::{credentials::UnixAccess, service::ShutdownMode, service_options};
use std::time::Duration;
use tokio::time::Instant;
/// Effective bounded foreground policy, using each actual official service section.
#[cfg(feature = "program")]
pub struct Settings {
    pub(crate) listener: ListenerSettings,
    pub(crate) work: Work,
}

#[cfg(feature = "program")]
pub(crate) enum Work {
    Auto,
    #[cfg(feature = "service")]
    Discovery(Box<ProviderSettings>),
    #[cfg(feature = "challenge")]
    Test(crate::challenge::Settings),
}

#[cfg(feature = "service")]
pub(crate) struct ProviderSettings {
    pub discovery: crate::settings::Settings,
    pub core: gnunet_nat::state::Limits,
    pub resolver: gnunet_resolver_broker::Limits,
}

pub(crate) struct ListenerSettings {
    pub native: server::Limits,
    pub ports: server::Ports,
    pub grace: Duration,
}
fn number(c: &Configuration, section: &[u8], key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(section, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn duration(
    c: &Configuration,
    section: &[u8],
    key: &[u8],
    default: Duration,
) -> Result<Duration, Failure> {
    let d = c
        .get_optional_time(section, key)?
        .map_or(default, Duration::from_micros);
    if d.is_zero()
        || d.as_micros() > u128::from(u64::MAX)
        || Instant::now().checked_add(d).is_none()
    {
        return Err("NAT foreground requires finite nonzero timer".into());
    }
    Ok(d)
}
#[cfg(feature = "program")]
impl Settings {
    /// Read the listener policy and only the provider configuration for its mode.
    ///
    /// # Errors
    ///
    /// Returns invalid configuration or resource limits.
    pub fn read(c: &Configuration, mode: Mode) -> Result<Self, Failure> {
        let listener = ListenerSettings::read(c, mode)?;
        let work = match mode {
            Mode::Auto => Work::Auto,
            #[cfg(feature = "service")]
            Mode::Nat => {
                #[cfg(feature = "reversal")]
                let discovery =
                    crate::settings::Settings::read_with_reversal(c, Reversal::installed(c)?)?;
                #[cfg(not(feature = "reversal"))]
                let discovery = crate::settings::Settings::read(c)?;
                Work::Discovery(Box::new(ProviderSettings::read(
                    c,
                    listener.native,
                    discovery,
                )?))
            }
            #[cfg(feature = "challenge")]
            Mode::Test => Work::Test(crate::challenge::Settings::read(c)?),
        };
        Ok(Self { listener, work })
    }
}

#[cfg(feature = "program")]
impl Work {
    pub(crate) const fn mode(&self) -> Mode {
        match self {
            Self::Auto => Mode::Auto,
            #[cfg(feature = "service")]
            Self::Discovery(_) => Mode::Nat,
            #[cfg(feature = "challenge")]
            Self::Test(_) => Mode::Test,
        }
    }
}

#[cfg(feature = "service")]
pub(super) fn embedded(
    c: &Configuration,
    reversal: Reversal,
) -> Result<(ListenerSettings, ProviderSettings), Failure> {
    let listener = ListenerSettings::read(c, Mode::Nat)?;
    let discovery = crate::settings::Settings::read_with_reversal(c, reversal)?;
    let providers = ProviderSettings::read(c, listener.native, discovery)?;
    Ok((listener, providers))
}

#[cfg(feature = "service")]
impl ProviderSettings {
    fn read(
        c: &Configuration,
        native: server::Limits,
        discovery: crate::settings::Settings,
    ) -> Result<Self, Failure> {
        Ok(Self {
            discovery,
            core: gnunet_nat::state::Limits {
                sources: native.clients,
                providers: number(c, b"nat-rust", b"MAX_PROVIDERS", 1024)?,
                events: number(c, b"nat-rust", b"MAX_EVENTS", 4096)?,
                ..gnunet_nat::state::Limits::default()
            },
            resolver: gnunet_resolver_broker::Limits {
                max_frame_bytes: 65535,
                io_chunk_bytes: native.io_slice_bytes,
                max_queued_frames: 64,
            },
        })
    }
}

impl ListenerSettings {
    fn read(c: &Configuration, mode: Mode) -> Result<Self, Failure> {
        let section = mode.service();
        let d = server::Limits::default();
        let native = server::Limits {
            clients: number(c, b"nat-rust", b"MAX_CLIENTS", d.clients)?,
            frame_bytes: number(c, b"nat-rust", b"FRAME_BYTES", d.frame_bytes)?,
            output_frames: number(c, b"nat-rust", b"OUTPUT_FRAMES", d.output_frames)?,
            output_bytes: number(c, b"nat-rust", b"OUTPUT_BYTES", d.output_bytes)?,
            io_slice_bytes: number(c, b"nat-rust", b"IO_SLICE_BYTES", d.io_slice_bytes)?,
            first_input: duration(c, b"nat-rust", b"FIRST_INPUT_TIMEOUT", d.first_input)?,
            input_lifetime: duration(c, b"nat-rust", b"INPUT_LIFETIME", d.input_lifetime)?,
            output_lifetime: duration(c, b"nat-rust", b"OUTPUT_LIFETIME", d.output_lifetime)?,
            transient_lifetime: match mode {
                #[cfg(feature = "challenge")]
                Mode::Test => {
                    duration(c, b"nat-rust", b"TRANSIENT_LIFETIME", d.transient_lifetime)?
                }
                _ => d.transient_lifetime,
            },
        };
        let flag = |key: &[u8]| -> Result<bool, Failure> {
            Ok(c.get_optional_yesno(section, key)?.unwrap_or(false))
        };
        Ok(Self {
            native,
            ports: server::Ports {
                options: service_options(c, section, ShutdownMode::Soft)?,
                unix: UnixAccess {
                    match_uid: flag(b"UNIX_MATCH_UID")?,
                    match_gid: flag(b"UNIX_MATCH_GID")?,
                },
            },
            grace: duration(c, b"nat-rust", b"SHUTDOWN_GRACE", Duration::from_secs(10))?,
        })
    }
}

#[cfg(all(feature = "program", test))]
mod tests {
    use super::*;

    #[test]
    fn auto_listener_does_not_parse_nat_discovery_settings() -> Result<(), Failure> {
        let mut config = Configuration::default();
        config.set_value(b"nat", b"USE_STUN", Some(b"YES"))?;
        config.set_value(b"nat-rust", b"MAX_HELPERS", Some(b"0"))?;
        config.set_value(b"nat-rust", b"MAX_CLIENTS", Some(b"9"))?;

        let settings = Settings::read(&config, Mode::Auto)?;
        assert_eq!(settings.work.mode(), Mode::Auto);
        assert_eq!(settings.listener.native.clients, 9);
        #[cfg(feature = "service")]
        assert!(Settings::read(&config, Mode::Nat).is_err());
        Ok(())
    }
}
