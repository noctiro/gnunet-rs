//! Family selection for the native UDP listener owner.

use crate::{Cause, diagnostics::Diagnostics, settings::SECTION};
use gnunet_config::Configuration;
pub use gnunet_service_runtime::network::IpBindings as Bindings;
use gnunet_service_runtime::network::{BindAttemptError, IpBindPlan};
use gnunet_udp_communicator_host::socket::SocketError;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

const BINDTO: &[u8] = b"BINDTO";
const BINDTO6: &[u8] = b"BINDTO6";

/// Native listener selection for an application-owned UDP communicator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalIngress {
    /// Require the families selected by the application's configuration.
    Configured,
    /// Require every listener in the application's selection.
    Explicit(Bindings),
}

impl LocalIngress {
    /// Select configured ingress if either official bind option is present.
    /// Startup validates the complete selection before it opens any listener.
    #[must_use]
    pub fn if_configured(config: &Configuration) -> Option<Self> {
        (config.get(SECTION, BINDTO).is_some() || config.get(SECTION, BINDTO6).is_some())
            .then_some(Self::Configured)
    }

    pub(super) fn plan(self, config: &Configuration) -> Result<IpBindPlan, Cause> {
        match self {
            Self::Configured => Ok(IpBindPlan::Required(configured_bindings(config)?)),
            Self::Explicit(binds) => {
                if ipv6_disabled(config)? && binds.ipv6().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "requested IPv6 UDP bind conflicts with DISABLE_V6",
                    )
                    .into());
                }
                Ok(IpBindPlan::Required(binds))
            }
        }
    }
}

fn ipv6_disabled(config: &Configuration) -> Result<bool, Cause> {
    Ok(config
        .get_optional_yesno(SECTION, b"DISABLE_V6")?
        .unwrap_or(false))
}

fn numeric_bind(value: &[u8], wildcard: IpAddr) -> Result<SocketAddr, Cause> {
    let text = std::str::from_utf8(value)?.trim();
    let address = if let Ok(port) = text.parse::<u16>() {
        SocketAddr::new(wildcard, port)
    } else if let Ok(address) = text.parse::<SocketAddr>() {
        address
    } else {
        SocketAddr::new(text.parse::<IpAddr>()?, 0)
    };
    Ok(address)
}

fn configured_ipv4(config: &Configuration) -> Result<Option<SocketAddrV4>, Cause> {
    config
        .get(SECTION, BINDTO)
        .map(
            |value| match numeric_bind(value, Ipv4Addr::UNSPECIFIED.into())? {
                SocketAddr::V4(address) => Ok(address),
                SocketAddr::V6(_) => {
                    Err("[communicator-udp] BINDTO requires an IPv4 address".into())
                }
            },
        )
        .transpose()
}

fn configured_ipv6(config: &Configuration) -> Result<Option<SocketAddrV6>, Cause> {
    config
        .get(SECTION, BINDTO6)
        .map(
            |value| match numeric_bind(value, Ipv6Addr::UNSPECIFIED.into())? {
                SocketAddr::V6(address) => Ok(address),
                SocketAddr::V4(_) => {
                    Err("[communicator-udp] BINDTO6 requires an IPv6 address".into())
                }
            },
        )
        .transpose()
}

fn configured_bindings(config: &Configuration) -> Result<Bindings, Cause> {
    let ipv6 = if ipv6_disabled(config)? {
        None
    } else {
        configured_ipv6(config)?
    };
    Ok(Bindings::new(configured_ipv4(config)?, ipv6)?)
}

pub(super) fn configured_plan(config: &Configuration) -> Result<IpBindPlan, Cause> {
    Ok(IpBindPlan::Available(configured_bindings(config)?))
}

pub(super) fn bind<S>(
    plan: IpBindPlan,
    reporter: &impl Diagnostics,
    mut open: impl FnMut(SocketAddr) -> Result<S, SocketError>,
) -> Result<Vec<S>, Cause> {
    let mut sockets = Vec::new();
    sockets.try_reserve_exact(plan.requested().addresses().count())?;
    plan.try_bind(
        |address| match open(address) {
            Ok(socket) => {
                sockets.push(socket);
                Ok(())
            }
            Err(error @ SocketError::FamilyUnavailable(_)) => {
                Err(BindAttemptError::FamilyUnavailable(error))
            }
            Err(error) => Err(BindAttemptError::Failed(error)),
        },
        |address, error| {
            reporter.warning(
                "udp.bind.family_unavailable",
                format_args!("{address}: {error}"),
            );
        },
    )?;
    if reporter.failed() {
        return Err("selected UDP bind logger failed".into());
    }
    Ok(sockets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_entries_accept_each_family_and_honor_disable_v6() -> Result<(), Cause> {
        let mut config = Configuration::default();
        assert_eq!(LocalIngress::if_configured(&config), None);
        let ipv6: SocketAddr = "[::1]:0".parse()?;
        let ipv4: SocketAddr = "127.0.0.1:0".parse()?;
        for (option, value, expected) in [
            (BINDTO, &b"127.0.0.1:0"[..], ipv4),
            (BINDTO6, &b"[::1]:0"[..], ipv6),
            (BINDTO6, &b"[fe80::1%7]:0"[..], "[fe80::1%7]:0".parse()?),
        ] {
            config.set_value(SECTION, option, Some(value))?;
            assert_eq!(
                LocalIngress::if_configured(&config),
                Some(LocalIngress::Configured)
            );
            assert!(
                matches!(configured_plan(&config)?, IpBindPlan::Available(binds) if binds.addresses().eq([expected]))
            );
            assert!(
                matches!(LocalIngress::Configured.plan(&config)?, IpBindPlan::Required(binds) if binds.addresses().eq([expected]))
            );
            config.set_value(SECTION, option, None)?;
        }

        config.set_value(SECTION, BINDTO, Some(b"127.0.0.1:0"))?;
        config.set_value(SECTION, BINDTO6, Some(b"[::1]:0"))?;
        assert!(
            matches!(configured_plan(&config)?, IpBindPlan::Available(binds) if binds.addresses().eq([ipv4, ipv6]))
        );
        config.set_value(SECTION, b"DISABLE_V6", Some(b"YES"))?;
        assert!(
            matches!(configured_plan(&config)?, IpBindPlan::Available(binds) if binds.addresses().eq([ipv4]))
        );
        let IpBindPlan::Required(binds) = LocalIngress::Configured.plan(&config)? else {
            return Err("embedded ingress did not require the selected listener".into());
        };
        assert!(binds.addresses().eq([ipv4]));
        config.set_value(SECTION, BINDTO, None)?;
        assert!(configured_plan(&config).is_err());
        assert!(LocalIngress::Configured.plan(&config).is_err());
        Ok(())
    }

    #[test]
    fn explicit_ingress_rejects_ipv6_disabled_by_configuration() -> Result<(), Cause> {
        let mut config = Configuration::default();
        let ipv4 = "127.0.0.1:0".parse()?;
        let ipv6 = "[::1]:0".parse()?;
        let both = Bindings::new(Some(ipv4), Some(ipv6))?;
        assert!(matches!(
            LocalIngress::Explicit(both).plan(&config)?,
            IpBindPlan::Required(binds) if binds == both
        ));

        config.set_value(SECTION, b"DISABLE_V6", Some(b"YES"))?;
        for bind in [both, Bindings::new(None, Some(ipv6))?] {
            let error = LocalIngress::Explicit(bind)
                .plan(&config)
                .err()
                .ok_or("disabled IPv6 listener accepted")?;
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::InvalidInput)
            );
        }
        let ipv4_only = Bindings::new(Some(ipv4), None)?;
        assert!(matches!(
            LocalIngress::Explicit(ipv4_only).plan(&config)?,
            IpBindPlan::Required(binds) if binds == ipv4_only
        ));
        Ok(())
    }
}
