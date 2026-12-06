//! Parse official DNS settings and local resource bounds before acquiring sockets.
use super::{GatewayLimits, ServerLimits};
use gnunet_config::Configuration;
use gnunet_dns_interception as core;
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use std::{net::SocketAddr, time::Duration};
mod exit;
#[cfg(all(
    feature = "apple-provider",
    any(
        target_os = "macos",
        all(target_os = "ios", not(target_abi = "macabi")),
        target_os = "visionos"
    )
))]
pub mod provider;
/// Original syntax, configuration or resource policy error.
pub type Failure = Box<dyn std::error::Error>;
/// Configuration section for Rust DNS host resource policy.
pub const LOCAL: &[u8] = b"dns-rust";
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(LOCAL, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}

/// Read a positive, finite, representable DNS duration.
///
/// # Errors
/// Returns the original parsing error or an invalid timer.
pub fn duration(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Failure> {
    let d = c
        .get_optional_time(LOCAL, key)?
        .map(Duration::from_micros)
        .unwrap_or(default);
    if d.is_zero()
        || d.as_micros() >= u128::from(u64::MAX)
        || std::time::Instant::now().checked_add(d).is_none()
    {
        return Err("DNS timers must be finite, positive and representable".into());
    }
    Ok(d)
}
/// Read UTF-8 text from the official DNS section.
///
/// # Errors
/// Returns a decoding error for invalid configured text.
pub fn text<'a>(c: &'a Configuration, key: &[u8], default: &'a str) -> Result<&'a str, Failure> {
    c.get(b"dns", key)
        .map(std::str::from_utf8)
        .transpose()
        .map(|v| v.unwrap_or(default))
        .map_err(Into::into)
}
/// Read an official DNS section switch, applying the default only when absent.
///
/// # Errors
/// Returns the original configuration error for a malformed switch.
pub fn yes(c: &Configuration, key: &[u8], default: bool) -> Result<bool, Failure> {
    Ok(c.get_optional_yesno(b"dns", key)?.unwrap_or(default))
}
/// Shared service policy validated before selecting a packet source.
#[non_exhaustive]
pub struct Common {
    /// DNS phase engine admission bounds.
    pub core: core::Limits,
    /// Local client I/O bounds.
    pub native: ServerLimits,
    /// Request expiry and resolver cache bounds.
    pub gateway: GatewayLimits,
    /// Explicit numeric upstream, keeping its original IPv6 zone.
    pub exit: SocketAddr,
    /// Configured listener ACLs, tolerance and shutdown mode.
    pub options: ServiceOptions,
    /// Required local peer credentials.
    pub unix: UnixAccess,
    /// Time allowed for coordinated service shutdown.
    pub grace: Duration,
    /// Absolute bound on each statistics operation.
    pub statistics_timeout: Duration,
}
impl Common {
    /// Read common policy for the ordinary desktop service.
    ///
    /// # Errors
    /// Returns the first invalid service option or bound.
    pub fn for_daemon(c: &Configuration) -> Result<Self, Failure> {
        Self::read(c, cfg!(windows))
    }
    fn read(c: &Configuration, supports_site_zone: bool) -> Result<Self, Failure> {
        let engine = core::Limits::default();
        let server = ServerLimits::default();
        let gateway = GatewayLimits::default();
        let clients = number(c, b"MAX_CLIENTS", engine.clients)?;
        let requests = number(c, b"MAX_REQUESTS", engine.requests)?;
        let payload = number(c, b"DNS_BYTES", engine.payload_bytes)?;
        let bytes = number(c, b"PAYLOAD_POOL_BYTES", engine.bytes)?;
        let slice = number(c, b"IO_SLICE_BYTES", server.io_slice_bytes)?;
        if !(1..=core::MAX_CLIENTS).contains(&clients)
            || requests == 0
            || requests > 4096
            || !(12..=core::MAX_DNS_BYTES).contains(&payload)
            || bytes < payload
            || bytes > 256 * 1024 * 1024
            || slice == 0
            || slice > usize::from(u16::MAX)
        {
            return Err("invalid bounded DNS interception resource policy".into());
        }
        let native = ServerLimits {
            clients,
            io_slice_bytes: slice,
            input_lifetime: duration(c, b"INPUT_LIFETIME", server.input_lifetime)?,
            callback_lifetime: duration(c, b"CALLBACK_LIFETIME", server.callback_lifetime)?,
            maintenance: duration(c, b"MAINTENANCE_INTERVAL", server.maintenance)?,
            ..server
        };
        let gateway = GatewayLimits {
            request_lifetime: duration(c, b"REQUEST_LIFETIME", gateway.request_lifetime)?,
            request_hard_lifetime: duration(
                c,
                b"REQUEST_HARD_LIFETIME",
                gateway.request_hard_lifetime,
            )?,
            resolver_sockets: number(c, b"DNSSTUB_SOCKETS", gateway.resolver_sockets)?,
        };
        gateway.validate(std::time::Instant::now())?;
        let exit = exit::read(c, supports_site_zone)?;
        let grace = duration(c, b"SHUTDOWN_GRACE", Duration::from_secs(60))?;
        Ok(Self {
            core: core::Limits {
                clients,
                requests,
                bytes,
                payload_bytes: payload,
            },
            native,
            gateway,
            exit,
            options: service_options(c, b"dns", ShutdownMode::Immediate)?,
            unix: UnixAccess {
                match_uid: yes(c, b"UNIX_MATCH_UID", cfg!(unix))?,
                match_gid: yes(c, b"UNIX_MATCH_GID", cfg!(unix))?,
            },
            grace,
            statistics_timeout: duration(c, b"STATISTICS_TIMEOUT", Duration::from_secs(5))?,
        })
    }
}
