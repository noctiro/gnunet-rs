//! Actual official configuration plus explicit finite native resource limits.
use super::Cause;
use crate::{Blocks, Limits, Underlays, cache, ip};
use gnunet_block::{
    bloom::NativeEndian,
    plugins::{Plugin, RevocationConfig},
};
use gnunet_config::Configuration;
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use std::time::Duration;

// Fallback for daemon configuration without the packaged policy.
const DEFAULT_DAEMON_BUCKET_SIZE: usize = 8;
const DEFAULT_DAEMON_CACHE_RESULTS: bool = false;

/// Qualified native DHT limits and official service policy.
pub struct Settings {
    pub(super) native: Limits,
    pub(super) underlays: Underlays,
    pub(super) access: UnixAccess,
    pub(super) options: ServiceOptions,
    pub(super) shutdown_grace: Duration,
    pub(crate) cache: cache::Backend,
    revocation: Option<RevocationConfig>,
    group_profile: NativeEndian,
}
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    Ok(c.get_optional_number(b"dht-rust", key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn size(c: &Configuration, section: &[u8], key: &[u8], default: usize) -> Result<usize, Cause> {
    Ok(c.get_optional_size(section, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn duration(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Cause> {
    let micros = c
        .get_optional_time(b"dht-rust", key)?
        .unwrap_or(u64::try_from(default.as_micros())?);
    let d = Duration::from_micros(micros);
    if micros == 0 || micros == u64::MAX || std::time::Instant::now().checked_add(d).is_none() {
        return Err("DHT native budgets must be finite, nonzero and representable".into());
    }
    Ok(d)
}
fn underlays(c: &Configuration) -> Result<Underlays, Cause> {
    let enabled = |section: &[u8], default: bool| {
        c.get_optional_yesno(section, b"ENABLED")
            .map(|v| v.unwrap_or(default))
    };
    let gnunet = enabled(b"dhtu-gnunet", true)?;
    let ip_enabled = enabled(b"dhtu-ip", false)?;
    let ip = if ip_enabled {
        let defaults = ip::Config::default();
        let network_size = c
            .get_optional_number(b"dhtu-ip", b"NSE")?
            .unwrap_or(defaults.network_size);
        let port = c
            .get_optional_number(b"dhtu-ip", b"UDP_PORT")?
            .map(u16::try_from)
            .transpose()
            .map_err(|_| "[dhtu-ip] UDP_PORT must fit 16 bits")?
            .unwrap_or(defaults.port);
        let bind = match c.get(b"dht-rust", b"IP_BIND") {
            Some(v) => Some(std::str::from_utf8(v)?.parse::<ip::BindAddress>()?),
            None => None,
        };
        Some(ip::Config {
            bind,
            port,
            network_size,
            ..defaults
        })
    } else {
        if c.get(b"dht-rust", b"IP_BIND").is_some() {
            return Err("[dht-rust] IP_BIND requires [dhtu-ip] ENABLED=YES".into());
        }
        None
    };
    match (gnunet, ip) {
        (true, None) => Ok(Underlays::Gnunet(())),
        (false, Some(ip)) => Ok(Underlays::Ip(ip)),
        (true, Some(ip)) => Ok(Underlays::Both { gnunet: (), ip }),
        (false, None) => Err("no DHT underlay is enabled".into()),
    }
}
impl Settings {
    /// Read official DHT policy and bounded native service settings.
    pub fn read(c: &Configuration) -> Result<Self, Cause> {
        let cache = cache::Backend::read(c)?;
        let underlays = underlays(c)?;
        let mut native = Limits {
            pils_profile: gnunet_pils::Profile::configured(c.get(b"PILS", b"PROFILE"), None)?,
            ..Limits::default()
        };
        native.local.clients = number(c, b"MAX_CLIENTS", native.local.clients)?;
        native.client_output.frames =
            number(c, b"MAX_CLIENT_OUTPUT_FRAMES", native.client_output.frames)?;
        native.client_output.bytes = size(
            c,
            b"dht-rust",
            b"MAX_CLIENT_OUTPUT_BYTES",
            native.client_output.bytes,
        )?;
        native.local.queries = number(c, b"MAX_QUERIES", native.local.queries)?;
        native.local.monitors = number(c, b"MAX_MONITORS", native.local.monitors)?;
        native.local.cache_records = number(c, b"CACHE_RECORDS", native.local.cache_records)?;
        native.local.cache_bytes = size(c, b"dhtcache", b"QUOTA", native.local.cache_bytes)?;
        native.network.cache_path_bytes = size(
            c,
            b"dht-rust",
            b"CACHE_PATH_BYTES",
            native.network.cache_path_bytes,
        )?;
        native.network.peers = number(c, b"MAX_PEERS", native.network.peers)?;
        native.network.routes = number(c, b"MAX_ROUTES", native.network.routes)?;
        native.network.output_frames =
            number(c, b"NETWORK_OUTPUT_FRAMES", native.network.output_frames)?;
        native.network.output_bytes = size(
            c,
            b"dht-rust",
            b"NETWORK_OUTPUT_BYTES",
            native.network.output_bytes,
        )?;
        native.network.bucket_size = c
            .get_optional_number(b"dht", b"BUCKET_SIZE")?
            .map(usize::try_from)
            .transpose()?
            .unwrap_or(DEFAULT_DAEMON_BUCKET_SIZE);
        native.network.cache_results = c
            .get_optional_yesno(b"dht", b"CACHE_RESULTS")?
            .unwrap_or(DEFAULT_DAEMON_CACHE_RESULTS);
        native.try_connect = c
            .get_optional_yesno(b"dht", b"DISABLE_TRY_CONNECT")?
            .map_or(native.try_connect, |disabled| !disabled);
        native.native_sends = number(c, b"MAX_NATIVE_SENDS", native.native_sends)?;
        native.initial = duration(c, b"INITIAL_LIFETIME", native.initial)?;
        native.source_lifetime = duration(c, b"SOURCE_LIFETIME", native.source_lifetime)?;
        native.input_lifetime = duration(c, b"INPUT_LIFETIME", native.input_lifetime)?;
        native.output_lifetime = duration(c, b"OUTPUT_LIFETIME", native.output_lifetime)?;
        native.retirement = duration(c, b"RETIREMENT_GRACE", native.retirement)?;
        native.discovery_lifetime = duration(c, b"DISCOVERY_LIFETIME", native.discovery_lifetime)?;
        native.addresses = number(c, b"HELLO_CANDIDATES", native.addresses)?;
        native.address_bytes = size(
            c,
            b"dht-rust",
            b"HELLO_CANDIDATE_BYTES",
            native.address_bytes,
        )?;
        let group_profile = match c.get(b"dht-rust", b"BLOCK_NATIVE_BYTE_ORDER") {
            None => NativeEndian::native(),
            Some(b"little" | b"LITTLE") => NativeEndian::Little,
            Some(b"big" | b"BIG") => NativeEndian::Big,
            Some(_) => return Err("DHT BLOCK_NATIVE_BYTE_ORDER must be little or big".into()),
        };
        let yes = |key: &[u8]| {
            c.get_optional_yesno(b"dht", key)
                .map(|v| v.unwrap_or(false))
        };
        let revocation = match (
            c.get(b"revocation", b"WORKBITS"),
            c.get(b"revocation", b"EPOCH_DURATION"),
        ) {
            (None, None) => None,
            (Some(_), Some(_)) => Some(RevocationConfig::from_native_values(
                c.get_number(b"revocation", b"WORKBITS")?,
                c.get_time(b"revocation", b"EPOCH_DURATION")?,
            )),
            _ => {
                return Err(
                    "revocation BLOCK plugin needs both WORKBITS and EPOCH_DURATION".into(),
                );
            }
        };
        Ok(Self {
            native,
            underlays,
            access: UnixAccess {
                match_uid: yes(b"UNIX_MATCH_UID")?,
                match_gid: yes(b"UNIX_MATCH_GID")?,
            },
            options: service_options(c, b"dht", ShutdownMode::Immediate)?,
            shutdown_grace: duration(c, b"SHUTDOWN_GRACE", Duration::from_secs(30))?,
            cache,
            revocation,
            group_profile,
        })
    }
    /// Read the credential policy used by the executable for native local binds.
    #[must_use]
    pub fn unix_access(&self) -> UnixAccess {
        self.access
    }

    pub(super) fn blocks(&self) -> Result<Blocks, Cause> {
        let installed = [
            Plugin::Test,
            Plugin::Dht,
            Plugin::Fs,
            Plugin::Gns,
            Plugin::Dns,
            Plugin::Regex,
            Plugin::SetTest,
            Plugin::Consensus,
            Plugin::SetIntersection,
            Plugin::SetUnion,
        ];
        let mut plugins = Vec::new();
        plugins.try_reserve_exact(installed.len() + usize::from(self.revocation.is_some()))?;
        plugins.extend_from_slice(&installed);
        if let Some(config) = self.revocation {
            plugins.push(Plugin::Revocation(config));
        }
        Ok(Blocks {
            plugins,
            group_profile: self.group_profile,
            hello_profile: self.native.pils_profile.hello(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_types::Error;
    use gnunet_wire::official::MAX_MESSAGE_SIZE;

    #[test]
    fn local_output_budget_keeps_the_official_frame_limit() -> Result<(), Cause> {
        let mut config = Configuration::default();
        config.set_value(b"dht-rust", b"MAX_CLIENT_OUTPUT_FRAMES", Some(b"3"))?;
        config.set_value(b"dht-rust", b"MAX_CLIENT_OUTPUT_BYTES", Some(b"64 KiB"))?;
        let framing = Settings::read(&config)?.native.client_framing()?;
        assert_eq!(framing.ordinary.frames, 3);
        assert_eq!(framing.ordinary.bytes, 64 * 1024);
        assert_eq!(framing.frame_bytes, MAX_MESSAGE_SIZE);

        config.set_value(b"dht-rust", b"MAX_CLIENT_OUTPUT_BYTES", Some(b"63 KiB"))?;
        assert!(matches!(
            Settings::read(&config)?.native.client_framing(),
            Err(Error::Capacity)
        ));
        Ok(())
    }
}
