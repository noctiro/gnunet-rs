use crate::network::permits_address;
use gnunet_config::Configuration;
use gnunet_service_runtime::network::{IpBindPlan, IpBindings, IpFamilies};
use gnunet_tcp_communicator_core::session::Policy;
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
};

const SECTION: &[u8] = b"communicator-tcp";
const BINDTO: &[u8] = b"BINDTO";
/// Native TCP peer ingress policy; the public TCP protocol is unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PeerMode {
    /// Bind/adopt configured peer listeners and publish their actual addresses.
    #[default]
    Listening,
    /// Initiate ordinary peer connections only; no listener or local address ADD.
    OutboundOnly,
}

/// A configured BINDTO hostname, not a public TRANSPORT address or DNS result.
#[derive(Debug)]
pub struct Hostname {
    name: Vec<u8>,
    port: u16,
}
impl Hostname {
    /// Original name passed to the shared official Resolver.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }
    /// Requested bind port; zero asks each actual socket's kernel for a port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}
#[derive(Debug)]
pub(crate) enum Binding {
    Sockets(IpBindPlan),
    Hostname(Hostname),
}

/// Parsed official TCP communicator options, independent of wire extensions.
pub struct Settings {
    binding: Option<Binding>,
    /// Original reference policy with official overrides.
    pub policy: Policy,
    families: IpFamilies,
    /// Selected PILS identity/HELLO profile, independent of the TCP handshake.
    pub identity_profile: gnunet_pils::Profile,
}
impl Binding {
    fn explicit(addresses: IpBindings, families: IpFamilies) -> Result<Self, Box<dyn Error>> {
        if addresses
            .addresses()
            .any(|address| !permits_address(families, address))
        {
            return Err("requested IPv6 TCP bind conflicts with DISABLE_V6".into());
        }
        Ok(Self::Sockets(addresses.into()))
    }
}

fn bindto(bind: &str, families: IpFamilies) -> Result<Binding, Box<dyn Error>> {
    if !bind.is_empty() && bind.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(Binding::Sockets(IpBindPlan::Available(
            IpBindings::wildcard(bind.parse()?, families),
        )));
    }
    let numeric = bind.parse::<SocketAddr>().ok().or_else(|| {
        let ip = bind
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(bind);
        ip.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0))
    });
    if let Some(address) = numeric {
        return Binding::explicit(address.try_into()?, families);
    }
    let (name, port) = match bind.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>()?),
        None => (bind, 0),
    };
    if name.is_empty()
        || name.len() > 255
        || name.bytes().any(|byte| {
            byte == 0 || byte.is_ascii_whitespace() || matches!(byte, b':' | b'[' | b']')
        })
    {
        return Err("BINDTO requires a bounded hostname, numeric address, or bare port".into());
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(name.len())?;
    bytes.extend_from_slice(name.as_bytes());
    Ok(Binding::Hostname(Hostname { name: bytes, port }))
}
impl Settings {
    pub(crate) fn has_binding(config: &Configuration) -> bool {
        config.get(SECTION, BINDTO).is_some()
    }

    /// Allowed native families, independent of the selected ingress addresses.
    #[must_use]
    pub const fn families(&self) -> IpFamilies {
        self.families
    }

    /// Only listening settings carry a binding that can create or adopt ingress.
    pub(crate) fn binding(&self) -> Option<&Binding> {
        self.binding.as_ref()
    }

    /// Original hostname awaiting resolution, if BINDTO selected a name.
    #[must_use]
    pub fn hostname(&self) -> Option<&Hostname> {
        match self.binding()? {
            Binding::Hostname(name) => Some(name),
            _ => None,
        }
    }

    /// Parse official BINDTO bare port, numeric address (including port0), or
    /// hostname with optional port. Hostnames remain unresolved until the
    /// original shared Resolver and prebinding owner actually run.
    pub fn parse(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        let mut settings = Self::session(config)?;
        let bind = std::str::from_utf8(
            config
                .get(SECTION, BINDTO)
                .ok_or("missing communicator-tcp BINDTO")?,
        )?;
        settings.binding = Some(bindto(bind, settings.families)?);
        Ok(settings)
    }

    pub(crate) fn for_listener(
        config: &Configuration,
        bind: IpBindings,
    ) -> Result<Self, Box<dyn Error>> {
        let mut settings = Self::session(config)?;
        settings.binding = Some(Binding::explicit(bind, settings.families)?);
        Ok(settings)
    }

    pub(crate) fn session(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        let identity_profile = gnunet_pils::Profile::configured(
            config.get(b"PILS", b"PROFILE"),
            config.get(b"communicator-tcp-rust", b"PILS_PROFILE"),
        )?;
        let families = if config
            .get_optional_yesno(SECTION, b"DISABLE_V6")?
            .unwrap_or(false)
        {
            IpFamilies::V4
        } else {
            IpFamilies::Both
        };
        let mut policy = Policy::reference(NonZeroUsize::new(1024).ok_or("entropy policy")?);
        if let Ok(max) = config.get_number(SECTION, b"MAX_QUEUE_LENGTH") {
            policy.max_backpressure = usize::try_from(max)?;
        }
        policy.rekey_interval_us = config
            .get_time(SECTION, b"REKEY_INTERVAL")
            .unwrap_or(policy.rekey_interval_us);
        policy.rekey_max_bytes = config
            .get_number(SECTION, b"REKEY_MAX_BYTES")
            .unwrap_or(policy.rekey_max_bytes);
        if policy.rekey_max_bytes == 0 {
            return Err("REKEY_MAX_BYTES must be positive".into());
        }
        Ok(Self {
            binding: None,
            policy,
            families,
            identity_profile,
        })
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn explicit_listeners_preserve_the_configured_ipv6_policy() -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        config.set_value(b"communicator-tcp", b"BINDTO", Some(b"12345"))?;
        assert!(matches!(
            Settings::parse(&config)?.binding(),
            Some(Binding::Sockets(IpBindPlan::Available(addresses)))
                if *addresses == IpBindings::wildcard(12345, IpFamilies::Both)
        ));
        let v4 = "127.0.0.1:0".parse()?;
        let v6 = "[::1]:23456".parse()?;
        let both = IpBindings::new(Some(v4), Some(v6))?;
        assert!(matches!(
            Settings::for_listener(&config, both)?.binding(),
            Some(Binding::Sockets(IpBindPlan::Required(addresses))) if *addresses == both
        ));

        config.set_value(b"communicator-tcp", b"DISABLE_V6", Some(b"YES"))?;
        assert_eq!(
            Settings::for_listener(&config, IpBindings::new(Some(v4), None)?)?.families(),
            IpFamilies::V4
        );
        assert!(Settings::for_listener(&config, IpBindings::new(None, Some(v6))?).is_err());
        assert!(Settings::for_listener(&config, both).is_err());
        assert!(matches!(
            Settings::parse(&config)?.binding(),
            Some(Binding::Sockets(IpBindPlan::Available(addresses)))
                if *addresses == IpBindings::wildcard(12345, IpFamilies::V4)
        ));
        Ok(())
    }
    #[test]
    fn outbound_profile_needs_no_bindto_and_preserves_peer_protocol_policy()
    -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        config.set_number(b"communicator-tcp", b"REKEY_MAX_BYTES", 777)?;
        let outbound = Settings::session(&config)?;
        assert!(outbound.binding().is_none());
        assert!(outbound.hostname().is_none());
        assert_eq!(outbound.policy.rekey_max_bytes, 777);
        let refusal = crate::listeners::Listeners::prepare(&outbound, Default::default())
            .err()
            .ok_or("outbound settings admitted listener preparation")?;
        assert_eq!(refusal.kind(), std::io::ErrorKind::InvalidInput);
        config.set_value(
            b"communicator-tcp",
            b"BINDTO",
            Some(b"invalid bind selection:letters"),
        )?;
        let selected = Settings::session(&config)?;
        assert!(selected.binding().is_none());
        assert!(selected.hostname().is_none());
        assert_eq!(
            selected.policy.rekey_max_bytes,
            outbound.policy.rekey_max_bytes
        );
        assert!(Settings::parse(&config).is_err());
        Ok(())
    }
    #[test]
    fn node_identity_profile_reaches_tcp_startup_settings_without_changing_handshake_policy()
    -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        config.set_value(b"communicator-tcp", b"BINDTO", Some(b"127.0.0.1:0"))?;
        config.set_number(b"communicator-tcp", b"REKEY_MAX_BYTES", 777)?;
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
        assert_eq!(selected.policy.rekey_max_bytes, 777);
        assert!(
            matches!(selected.binding(), Some(Binding::Sockets(IpBindPlan::Required(addresses))) if addresses.addresses().eq([SocketAddr::from(([127, 0, 0, 1], 0))]))
        );
        config.set_value(
            b"communicator-tcp-rust",
            b"PILS_PROFILE",
            Some(b"reference-0.29.1"),
        )?;
        let failure = Settings::parse(&config)
            .err()
            .ok_or("incoherent TCP identity profile admitted")?;
        assert_eq!(
            failure.downcast_ref::<gnunet_types::Error>(),
            Some(&gnunet_types::Error::Conflict)
        );
        config.set_value(
            b"communicator-tcp-rust",
            b"PILS_PROFILE",
            Some(b"deterministic"),
        )?;
        assert_eq!(
            Settings::parse(&config)?.identity_profile,
            selected.identity_profile
        );
        Ok(())
    }
}
