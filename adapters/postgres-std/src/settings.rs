use super::Error;
use gnunet_config::{Configuration, ProcessEnvironment};
use std::{fmt, path::PathBuf, time::Duration};
use tokio_postgres::{
    Config,
    config::{Host, SslMode, SslNegotiation},
};
use tokio_postgres_rustls::MakeRustlsConnect;

mod conninfo;
mod trust;

use trust::Trust;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_CONNINFO_BYTES: usize = 16 * 1024;
const MAX_ENDPOINTS: usize = 16;

/// Validated database endpoints, TLS policy and per-operation deadline.
pub struct Settings {
    config: Config,
    timeout: Duration,
    tls: Option<Trust>,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("timeout", &self.timeout)
            .field("ssl_mode", &self.config.get_ssl_mode())
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Read a GNUnet PostgreSQL backend section.
    ///
    /// The official `CONFIG` holds a connection URI or keyword string and
    /// accepts `sslmode=verify-full` with an optional `sslrootcert` file.
    /// `OPERATION_TIMEOUT` controls the startup and operation time bounds.
    /// An optional `TLS_ROOT_FILE` selects private trust anchors for required TLS.
    ///
    /// # Errors
    /// Returns a redacted error for malformed options or incompatible TLS settings.
    pub fn read(configuration: &Configuration, section: &[u8]) -> Result<Self, Error> {
        Self::read_with_default(configuration, section, b"")
    }

    /// Read one backend section using its official default when CONFIG is absent.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::read`].
    pub fn read_with_default(
        configuration: &Configuration,
        section: &[u8],
        default: &[u8],
    ) -> Result<Self, Error> {
        let conninfo = configuration.get(section, b"CONFIG").unwrap_or(default);
        let timeout = configuration
            .get_optional_time(section, b"OPERATION_TIMEOUT")
            .map_err(|_| Error::TimeoutSetting)?
            .map_or(DEFAULT_TIMEOUT, Duration::from_micros);
        let root = configuration
            .get(section, b"TLS_ROOT_FILE")
            .map(|_| {
                configuration.get_absolute_filename(section, b"TLS_ROOT_FILE", &ProcessEnvironment)
            })
            .transpose()
            .map_err(|_| Error::TrustRoots)?;
        Self::parse(conninfo, timeout, root)
    }

    fn parse(conninfo: &[u8], timeout: Duration, root: Option<PathBuf>) -> Result<Self, Error> {
        if !(Duration::from_millis(1)..=MAX_TIMEOUT).contains(&timeout) {
            return Err(Error::TimeoutSetting);
        }
        if conninfo.len() > MAX_CONNINFO_BYTES || conninfo.contains(&0) {
            return Err(Error::ConnectionString);
        }
        let input = str::from_utf8(conninfo).map_err(|_| Error::ConnectionString)?;
        let (mut config, options) = conninfo::parse(input.trim_ascii())?;

        if config.get_hosts().is_empty() {
            if options.verify_full && !config.get_hostaddrs().is_empty() {
                return Err(Error::TlsPolicy);
            }
            if config.get_hostaddrs().is_empty() {
                #[cfg(unix)]
                config.host("/tmp");
                #[cfg(not(unix))]
                config.host("localhost");
            } else {
                // Keep the explicit dial address and use the same IP as the
                // TLS reference identity unless the operator supplied a name.
                for address in config.get_hostaddrs().to_vec() {
                    config.host(address.to_string());
                }
            }
        }
        let hosts = config.get_hosts();
        let addresses = config.get_hostaddrs();
        let endpoints = hosts.len().max(addresses.len());
        let ports = config.get_ports();
        if endpoints > MAX_ENDPOINTS
            || (!hosts.is_empty() && !addresses.is_empty() && hosts.len() != addresses.len())
            || (ports.len() > 1 && ports.len() != endpoints)
            || ports.contains(&0)
            || hosts.iter().any(|host| match host {
                Host::Tcp(name) => name.is_empty() || name.contains('\0'),
                #[cfg(unix)]
                Host::Unix(path) => path.as_os_str().as_encoded_bytes().contains(&0),
            })
        {
            return Err(Error::Endpoints);
        }
        if [
            config.get_user(),
            config.get_dbname(),
            config.get_options(),
            config.get_application_name(),
        ]
        .into_iter()
        .flatten()
        .any(|value| value.contains('\0'))
            || config
                .get_password()
                .is_some_and(|value| value.contains(&0))
        {
            return Err(Error::ConnectionString);
        }

        let tls = select_trust(&mut config, options, root)?;
        config.connect_timeout(
            config
                .get_connect_timeout()
                .copied()
                .map_or(timeout, |limit| limit.min(timeout)),
        );
        Ok(Self {
            config,
            timeout,
            tls,
        })
    }

    /// The maximum elapsed time for one startup or database operation.
    pub const fn operation_timeout(&self) -> Duration {
        self.timeout
    }

    pub(super) const fn config(&self) -> &Config {
        &self.config
    }

    pub(super) async fn tls(&self) -> Result<Option<MakeRustlsConnect>, Error> {
        match &self.tls {
            Some(trust) => trust
                .connector(self.config.get_ssl_negotiation())
                .await
                .map(Some),
            None => Ok(None),
        }
    }
}

fn select_trust(
    config: &mut Config,
    options: conninfo::TlsOptions,
    legacy_root: Option<PathBuf>,
) -> Result<Option<Trust>, Error> {
    if let Some(path) = &options.root_cert
        && (legacy_root.is_some() || path.as_os_str() == "system")
    {
        return Err(Error::TlsPolicy);
    }
    let mode = config.get_ssl_mode();
    let hosts = config.get_hosts();
    let has_local = hosts.iter().any(|host| !matches!(host, Host::Tcp(_)));
    let only_local = has_local && hosts.iter().all(|host| !matches!(host, Host::Tcp(_)));
    if has_local && !config.get_hostaddrs().is_empty() {
        return Err(Error::TlsPolicy);
    }
    // libpq ignores sslmode for Unix sockets. Keep mixed verified transports
    // out of the driver's shared TLS mode rather than downgrading TCP.
    if options.verify_full && only_local {
        config.ssl_mode(SslMode::Disable);
        return Ok(None);
    }
    let root = options.root_cert.or(legacy_root);
    if (has_local && mode == SslMode::Require)
        || (mode != SslMode::Require
            && (root.is_some() || config.get_ssl_negotiation() == SslNegotiation::Direct))
    {
        return Err(Error::TlsPolicy);
    }
    if mode == SslMode::Disable || only_local {
        config.ssl_mode(SslMode::Disable);
        return Ok(None);
    }
    Ok(Some(match root {
        Some(path) => Trust::file(&path)?,
        None if options.verify_full => Trust::UserDefault,
        None => Trust::Mozilla,
    }))
}

#[cfg(test)]
mod tests;
