//! Actual official NAT and per-registration configuration; Rust-only resource
//! limits do not create private protocol or competing address authorization.
#[cfg(feature = "reversal")]
mod helper_programs;
#[cfg(feature = "reversal")]
use crate::helpers;
use crate::{Error, stun, work_settings};
use gnunet_config::Configuration;
use gnunet_nat::{address::SocketAddress, state::Options};
use gnunet_types::Error as Fault;
#[cfg(feature = "reversal")]
pub use helper_programs::HelperPrograms;
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::Duration,
};
/// Configuration failure retains its actual source class.
#[derive(Debug)]
pub enum ConfigError {
    /// Actual configuration parser/getter/path failure.
    Configuration(gnunet_config::Error),
    /// Bounded native/protocol failure.
    Host(Error),
}
impl From<gnunet_config::Error> for ConfigError {
    fn from(e: gnunet_config::Error) -> Self {
        Self::Configuration(e)
    }
}
impl From<Error> for ConfigError {
    fn from(e: Error) -> Self {
        Self::Host(e)
    }
}
impl From<Fault> for ConfigError {
    fn from(e: Fault) -> Self {
        Self::Host(e.into())
    }
}
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(e) => e.fmt(f),
            Self::Host(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Configuration(e) => Some(e),
            Self::Host(e) => Some(e),
        }
    }
}
fn yes(c: &Configuration, section: &[u8], key: &[u8], default: bool) -> Result<bool, ConfigError> {
    Ok(c.get_optional_yesno(section, key)?.unwrap_or(default))
}
fn time(
    c: &Configuration,
    section: &[u8],
    key: &[u8],
    default: u64,
) -> Result<Duration, ConfigError> {
    work_settings::time(c, section, key, default)
}

fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, ConfigError> {
    work_settings::number(c, key, default)
}

/// Original effective registration HOLE_EXTERNAL selector.
#[derive(Clone, Debug)]
pub enum External {
    /// No usable configured external hole.
    None,
    /// Actual user-configured literal endpoint.
    Literal(SocketAddress),
    /// Original host+port requiring real Resolver callbacks.
    Dns {
        /// Exact bounded host from configuration.
        host: Vec<u8>,
        /// User-configured external port.
        port: u16,
    },
    /// Actual global external-IP monitor, with configured port.
    Auto(u16),
}

impl External {
    fn read(raw: &[u8]) -> Result<Self, Fault> {
        let raw = core::str::from_utf8(raw).map_err(|_| Fault::Malformed)?;
        if raw.len() > 2048 || raw.as_bytes().contains(&0) {
            return Err(Fault::TooLarge);
        }

        // A bracketed value is a numeric IPv6 endpoint. Like C, ignore a
        // malformed one without starting DNS or closing the registration.
        if let Some(raw) = raw.strip_prefix('[') {
            let endpoint = raw.split_once("]:").and_then(|(host, port)| {
                Some((host.parse::<Ipv6Addr>().ok()?, port.parse().ok()?))
            });
            return Ok(endpoint.map_or(Self::None, |(ip, port)| {
                Self::Literal(SocketAddr::new(ip.into(), port).into())
            }));
        }

        let (host, port) = raw.rsplit_once(':').ok_or(Fault::Malformed)?;
        let port = port.parse().map_err(|_| Fault::Malformed)?;
        if host.eq_ignore_ascii_case("AUTO") {
            return Ok(Self::Auto(port));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Literal(SocketAddr::new(ip, port).into()));
        }
        if host.is_empty()
            || host.len() > 253
            || host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '[' || c == ']')
        {
            return Err(Fault::InvalidInput);
        }
        let mut name = Vec::new();
        name.try_reserve_exact(host.len())
            .map_err(|_| Fault::Capacity)?;
        name.extend_from_slice(host.as_bytes());
        Ok(Self::Dns { host: name, port })
    }
}

/// Source-specific configuration resolved from the actual REGISTER section.
#[derive(Clone, Debug)]
pub struct Registration {
    /// Pure core options from actual NAT config.
    pub options: Options,
    /// Original source's external address mode.
    pub external: External,
}
/// Authority for raw NAT reversal. Ordinary discovery does not need it.
#[derive(Debug, Default)]
#[non_exhaustive]
pub enum Reversal {
    /// Disable raw reversal while preserving ordinary address discovery.
    #[default]
    Disabled,
    /// Use explicitly authorized observer and sender programs.
    #[cfg(feature = "reversal")]
    Programs(HelperPrograms),
}

impl Reversal {
    #[cfg(feature = "service")]
    pub(super) const fn uses_programs(&self) -> bool {
        match self {
            Self::Disabled => false,
            #[cfg(feature = "reversal")]
            Self::Programs(_) => true,
        }
    }

    #[cfg(all(feature = "program", feature = "service", feature = "reversal"))]
    pub(crate) fn installed(c: &Configuration) -> Result<Self, ConfigError> {
        Ok(Self::Programs(HelperPrograms {
            paths: helpers::Paths {
                server: c.suid_binary_path(b"gnunet-helper-nat-server")?,
                client: c.suid_binary_path(b"gnunet-helper-nat-client")?,
            },
        }))
    }
}

/// Capability and limits for original native NAT reversal helpers.
#[cfg(feature = "reversal")]
#[derive(Clone, Debug)]
pub(crate) struct Helpers {
    pub(crate) paths: helpers::Paths,
    pub(crate) limits: helpers::Limits,
}

/// Explicit deployment authorization for scheduled outbound STUN probes.
#[derive(Clone, Debug)]
pub struct ActiveStun {
    pub(crate) servers: stun::Servers,
    pub(crate) interval: Duration,
    pub(crate) datagrams: usize,
}

/// Effective service settings. Each timer is finite; its original native target
/// is assigned once when scheduled/admitted, never reset by a poll or rollback.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Actual ENABLE_UPNP setting.
    pub enable_upnp: bool,
    /// Actual ENABLE_IPSCAN setting.
    pub enable_ipscan: bool,
    /// Actual RETURN_LOCAL_ADDRESSES setting.
    pub return_local_addresses: bool,
    /// Configured complete interface-scan interval.
    pub interface_interval: Duration,
    /// Configured periodic dynamic-DNS interval.
    pub dyndns_interval: Duration,
    /// Configured external-IP monitor interval.
    pub external_interval: Duration,
    /// Configured STUN freshness, independent from query deadline.
    pub stun_stale: Duration,
    /// Outbound probing policy. Passive client STUN observations are independent.
    pub active_stun: Option<ActiveStun>,
    /// Original per-provider/request network deadline.
    pub job_timeout: Duration,
    /// Independent explicit cleanup deadline.
    pub cleanup_timeout: Duration,
    /// Actual mapping-check interval (official5minutes).
    pub mapping_interval: Duration,
    /// Maximum concurrently owned jobs, including cleanup.
    pub jobs: usize,
    /// Maximum actual/potential mapping leases.
    pub mappings: usize,
    /// Actual native interface limits.
    pub interfaces: gnunet_native::interfaces::Limits,
    #[cfg(feature = "reversal")]
    pub(crate) helpers: Option<Helpers>,
}
impl Settings {
    /// Read ordinary provider settings without selecting raw reversal authority.
    pub fn read(c: &Configuration) -> Result<Self, ConfigError> {
        Self::read_with_reversal(c, Reversal::Disabled)
    }

    /// Read provider settings and validate the budgets of any selected reversal programs.
    pub fn read_with_reversal(c: &Configuration, reversal: Reversal) -> Result<Self, ConfigError> {
        let active_stun = if yes(c, b"nat", b"USE_STUN", false)? {
            Some(ActiveStun {
                servers: stun::Servers::read(c)?.ok_or(Fault::InvalidInput)?,
                interval: time(c, b"nat", b"STUN_FREQUENCY", stun::DEFAULT_FREQUENCY_MICROS)?,
                datagrams: number(c, b"MAX_STUN_DATAGRAMS", 1024)?,
            })
        } else {
            None
        };
        #[cfg(feature = "reversal")]
        let helpers = match reversal {
            Reversal::Disabled => None,
            Reversal::Programs(programs) => Some(Helpers {
                paths: programs.paths,
                limits: work_settings::helper_limits::<ConfigError>(c)?,
            }),
        };
        #[cfg(not(feature = "reversal"))]
        let Reversal::Disabled = reversal;
        let jobs = work_settings::jobs::<ConfigError>(c)?;
        let mappings = number(c, b"MAX_MAPPINGS", 256)?;
        Ok(Self {
            enable_upnp: yes(c, b"nat", b"ENABLE_UPNP", true)?,
            enable_ipscan: yes(c, b"nat", b"ENABLE_IPSCAN", true)?,
            return_local_addresses: yes(c, b"nat", b"RETURN_LOCAL_ADDRESSES", false)?,
            interface_interval: time(c, b"nat", b"IFC_SCAN_FREQUENCY", 900_000_000)?,
            dyndns_interval: time(c, b"nat", b"DYNDNS_FREQUENCY", 420_000_000)?,
            external_interval: time(c, b"nat", b"HOSTNAME_DNS_FREQUENCY", 1_200_000_000)?,
            stun_stale: time(c, b"nat", b"STUN_STALE", 3_600_000_000)?,
            active_stun,
            job_timeout: work_settings::job_timeout::<ConfigError>(c)?,
            cleanup_timeout: time(c, b"nat-rust", b"CLEANUP_TIMEOUT", 1_000_000)?,
            mapping_interval: Duration::from_secs(300),
            jobs,
            mappings,
            interfaces: gnunet_native::interfaces::Limits {
                nodes: number(c, b"MAX_INTERFACE_NODES", 4096)?,
                addresses: number(c, b"MAX_INTERFACE_ADDRESSES", 1024)?,
                name_bytes: 256,
            },
            #[cfg(feature = "reversal")]
            helpers,
        })
    }
    /// Parse only the actual caller's REGISTER section and HOLE_EXTERNAL.
    pub fn registration(
        &self,
        c: &Configuration,
        section: &[u8],
    ) -> Result<Registration, ConfigError> {
        let external = c
            .get(section, b"HOLE_EXTERNAL")
            .map_or(Ok(External::None), External::read)?;
        let options = Options {
            enable_upnp: self.enable_upnp,
            return_local_addresses: self.return_local_addresses,
            auto_external_port: match external {
                External::Auto(port) => Some(port),
                _ => None,
            },
        };
        Ok(Registration { options, external })
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, Configuration, External, Settings, SocketAddress, stun};
    use std::net::Ipv6Addr;

    #[test]
    fn manual_ipv6_is_independent_of_nat_listener_configuration() -> Result<(), ConfigError> {
        let mut config = Configuration::default();
        config.set_value(b"nat", b"DISABLEV6", Some(b"YES"))?;
        let settings = Settings::read(&config)?;
        for value in [b"[::1]:31086".as_slice(), b"::1:31086"] {
            config.set_value(b"test", b"HOLE_EXTERNAL", Some(value))?;
            let registration = settings.registration(&config, b"test")?;
            assert!(matches!(
                registration.external,
                External::Literal(SocketAddress::V6 { ip, port: 31086, flow: 0, scope: 0 })
                    if ip == Ipv6Addr::LOCALHOST.octets()
            ));
        }
        Ok(())
    }

    #[test]
    fn invalid_bracketed_manual_endpoint_does_not_start_a_provider() -> Result<(), ConfigError> {
        let mut config = Configuration::default();
        let settings = Settings::read(&config)?;
        for value in [
            b"[localhost]:31086".as_slice(),
            b"[127.0.0.1]:31086",
            b"[AUTO]:31086",
            b"[fe80::1%2]:31086",
            b"[::1:31086",
            b"[::1]:invalid",
        ] {
            config.set_value(b"test", b"HOLE_EXTERNAL", Some(value))?;
            let registration = settings.registration(&config, b"test")?;
            assert!(matches!(registration.external, External::None), "{value:?}");
            assert_eq!(registration.options.auto_external_port, None);
        }
        Ok(())
    }

    #[cfg(feature = "reversal")]
    #[test]
    fn only_explicit_reversal_reads_helper_budgets() -> Result<(), ConfigError> {
        use super::{HelperPrograms, Reversal};
        use crate::helpers::Paths;
        use gnunet_types::Error as Fault;

        let mut config = Configuration::default();
        config.set_value(b"nat-rust", b"MAX_HELPERS", Some(b"0"))?;
        assert!(Settings::read(&config)?.helpers.is_none());

        let programs = Reversal::Programs(HelperPrograms {
            paths: Paths {
                server: "observer".into(),
                client: "sender".into(),
            },
        });
        assert!(matches!(
            Settings::read_with_reversal(&config, programs),
            Err(ConfigError::Host(crate::Error::Protocol(Fault::Capacity)))
        ));
        Ok(())
    }

    #[test]
    fn outbound_stun_requires_explicit_enablement_and_servers() -> Result<(), ConfigError> {
        let mut config = Configuration::default();
        config.set_value(b"nat", b"STUN_SERVERS", Some(b"127.0.0.1:3479 [::1]"))?;
        assert!(Settings::read(&config)?.active_stun.is_none());

        config.set_value(b"nat", b"USE_STUN", Some(b"YES"))?;
        let selected = Settings::read(&config)?.active_stun;
        assert_eq!(
            selected
                .as_ref()
                .map(|stun| stun.servers.iter().collect::<Vec<_>>()),
            Some(vec![(&b"127.0.0.1"[..], 3479), (&b"::1"[..], 3478)]),
        );

        config.set_value(b"nat", b"STUN_SERVERS", None)?;
        assert!(stun::Servers::read(&config)?.is_none());
        assert!(Settings::read(&config).is_err());
        Ok(())
    }
}
