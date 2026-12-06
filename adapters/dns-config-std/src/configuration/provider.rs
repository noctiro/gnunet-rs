//! Explicit bundle defaults and configuration, shared by provider and control.
use super::{Common, Failure, LOCAL, duration, number};
use crate::flows::{FlowLimits, RelayLimits};
use gnunet_apple_dns_proxy::SiteLocalInterface;
use gnunet_config::{Configuration, Installation, ProjectData};
use std::time::{Duration, Instant};
use std::{path::Path, sync::Arc};

/// A complete provider snapshot; parsing never starts I/O owners or acquires flow slots.
#[non_exhaustive]
pub struct Provider {
    /// Policy shared with the service.
    pub common: Common,
    /// UDP flow and batch bounds.
    pub udp: FlowLimits,
    /// Maximum simultaneous TCP relays.
    pub tcp_flows: usize,
    /// Per-relay buffer and deadline policy.
    pub tcp: RelayLimits,
    /// Deployment default for unbound site-local TCP without a native interface or scope.
    pub site_local_tcp_interface: Option<SiteLocalInterface>,
    /// Deadline for a submitted upstream UDP send.
    pub send_timeout: Duration,
}
impl Provider {
    /// Load installation defaults and the selected file, validating the resulting snapshot.
    ///
    /// # Errors
    /// Returns the file, syntax, identity or resource error before native activation.
    pub fn load(
        filename: &Path,
        resources: &Path,
        binaries: &Path,
    ) -> Result<(Configuration, Self), Failure> {
        let config = load(filename, resources, binaries)?;
        let policy = Self::read(&config)?;
        Ok((config, policy))
    }

    /// Validate the same service and flow policy consumed by the live provider.
    ///
    /// # Errors
    /// Returns the original invalid option or unsupported combination of limits.
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        if c.get(b"dns", b"USERNAME").is_some() {
            return Err("the operating system supplies DNS provider identity; [dns] USERNAME is unsupported in this provider profile".into());
        }
        let common = Common::read(c, true)?;
        let defaults = FlowLimits::default();
        let open_timeout = duration(c, b"NATIVE_OPEN_TIMEOUT", defaults.open_timeout)?;
        let multicast = c
            .get_optional_yesno(LOCAL, b"NATIVE_MULTICAST_RELAY")?
            .unwrap_or(false);
        let udp = FlowLimits {
            flows: number(c, b"NATIVE_FLOWS", defaults.flows)?,
            read: gnunet_apple_dns_proxy::ReadLimits {
                datagrams: number(c, b"NATIVE_BATCH_DATAGRAMS", defaults.read.datagrams)?,
                datagram_bytes: common.core.payload_bytes,
                batch_bytes: number(c, b"NATIVE_BATCH_BYTES", defaults.read.batch_bytes)?,
            },
            open_timeout,
            multicast_timeout: multicast.then_some(common.gateway.request_hard_lifetime),
        };
        udp.validate()?;
        let defaults = RelayLimits::default();
        let tcp = RelayLimits {
            buffer_bytes: number(c, b"NATIVE_TCP_CHUNK_BYTES", defaults.buffer_bytes)?,
            open_timeout,
            write_timeout: duration(c, b"NATIVE_TCP_WRITE_TIMEOUT", defaults.write_timeout)?,
            idle_timeout: duration(c, b"NATIVE_TCP_IDLE_TIMEOUT", defaults.idle_timeout)?,
        };
        let tcp_flows = number(c, b"NATIVE_TCP_FLOWS", 32)?;
        tcp.validate_pool(tcp_flows, Instant::now())?;
        let site_local_tcp_interface = c
            .get(LOCAL, b"APPLE_SITE_LOCAL_TCP_INTERFACE")
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| "APPLE_SITE_LOCAL_TCP_INTERFACE must be a UTF-8 interface name")?
            .map(str::parse)
            .transpose()?;
        let send_timeout = duration(c, b"NATIVE_UPSTREAM_SEND_TIMEOUT", Duration::from_secs(30))?;
        Ok(Self {
            common,
            udp,
            tcp,
            tcp_flows,
            site_local_tcp_interface,
            send_timeout,
        })
    }
}

fn load(filename: &Path, resources: &Path, binaries: &Path) -> Result<Configuration, Failure> {
    let project = Arc::new(ProjectData::default());
    let installation = Installation::from_locations(&project, resources, Some(binaries))?;
    let mut config = Configuration::with_installation(project, installation, Default::default())?;
    config.load_explicit(
        Some(&resources.join("share/gnunet/config.d")),
        Some(filename),
    )?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_local_tcp_interface_is_optional_and_checked_before_activation() -> Result<(), Failure> {
        const KEY: &[u8] = b"APPLE_SITE_LOCAL_TCP_INTERFACE";
        let mut config = Configuration::default();
        config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
        if Provider::read(&config)?.site_local_tcp_interface.is_some() {
            return Err("provider selected an implicit site-local TCP interface".into());
        }
        config.set_value(LOCAL, KEY, Some(b"utun3"))?;
        if Provider::read(&config)?.site_local_tcp_interface != Some("utun3".parse()?) {
            return Err("provider lost the configured site-local TCP interface".into());
        }
        config.set_value(LOCAL, KEY, Some(b"utun3,utun4"))?;
        if Provider::read(&config).is_ok() {
            return Err("provider accepted multiple default site-local TCP interfaces".into());
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_flow_policy_before_activation() -> Result<(), Failure> {
        let mut config = Configuration::default();
        config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
        let policy = Provider::read(&config)?;
        policy.tcp.validate_pool(policy.tcp_flows, Instant::now())?;
        policy.udp.validate()?;
        for (key, value) in [
            (&b"NATIVE_FLOWS"[..], &b"0"[..]),
            (b"NATIVE_BATCH_DATAGRAMS", b"1025"),
            (b"NATIVE_BATCH_BYTES", b"12"),
            (b"NATIVE_TCP_FLOWS", b"0"),
            (b"NATIVE_TCP_CHUNK_BYTES", b"1048577"),
            (b"NATIVE_UPSTREAM_SEND_TIMEOUT", b"0 s"),
            (b"STATISTICS_TIMEOUT", b"forever"),
        ] {
            config.set_value(LOCAL, key, Some(value))?;
            if Provider::read(&config).is_ok() {
                return Err(
                    format!("provider accepted invalid {}", String::from_utf8_lossy(key)).into(),
                );
            }
            config.set_value(LOCAL, key, None)?;
        }
        Ok(())
    }
}
