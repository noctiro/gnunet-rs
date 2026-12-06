//! Assemble validated policy with the chosen packet source and client limits.
#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
use crate::configured::Failure;
use crate::configured::statistics;
use crate::{GatewayLimits, Limits, core};
#[cfg(any(
    test,
    all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    )
))]
use gnunet_config::Configuration;
use gnunet_dns_config::configuration::Common;
#[cfg(any(
    test,
    all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    )
))]
pub(super) use gnunet_dns_config::configuration::LOCAL;
#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
pub(super) use gnunet_dns_config::configuration::{duration, text, yes};
use gnunet_service_runtime::{credentials::UnixAccess, service::ServiceOptions};
use std::{net::SocketAddr, time::Duration};

pub(super) struct Settings {
    pub core: core::Limits,
    pub native: Limits,
    pub gateway: GatewayLimits,
    pub packets: crate::configured::source::Settings,
    pub exit: SocketAddr,
    pub options: ServiceOptions,
    pub unix: UnixAccess,
    pub resolver: gnunet_resolver_broker::Limits,
    pub grace: Duration,
    pub statistics: statistics::Limits,
}
impl Settings {
    #[cfg(all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    ))]
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        let common = Common::for_daemon(c)?;
        let packets = crate::configured::source::Settings::for_daemon(c, &common)?;
        Ok(Self::new(common, packets))
    }
    #[cfg(apple_dns_proxy)]
    pub(super) fn from_provider(
        policy: gnunet_dns_config::configuration::provider::Provider,
    ) -> Self {
        Self::new(
            policy.common,
            crate::configured::source::Settings::ApplicationFlows(policy.udp),
        )
    }
    fn new(common: Common, packets: crate::configured::source::Settings) -> Self {
        let slice = common.native.io_slice_bytes;
        Self {
            core: common.core,
            native: common.native,
            gateway: common.gateway,
            packets,
            exit: common.exit,
            options: common.options,
            unix: common.unix,
            resolver: gnunet_resolver_broker::Limits {
                max_frame_bytes: 65535,
                io_chunk_bytes: slice,
                max_queued_frames: 4,
            },
            grace: common.grace,
            statistics: statistics::Limits {
                operation: common.statistics_timeout,
                max_frame_bytes: 512,
                write_chunk_bytes: slice.min(512),
            },
        }
    }
}
#[cfg(all(test, apple_dns_proxy))]
mod tests {
    use super::*;
    use crate::configured::Failure;
    #[test]
    fn provider_profile_ignores_helper_only_configuration() -> Result<(), Failure> {
        let mut config = Configuration::new(Default::default());
        config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
        config.set_value(b"dns", b"IPV4ADDR", Some(b"not-an-address"))?;
        config.set_value(b"dns", b"IFNAME", Some(b"not a valid interface"))?;
        config.set_value(LOCAL, b"HELPER_BINARY", Some(b"relative-helper"))?;
        let provider = Settings::from_provider(
            gnunet_dns_config::configuration::provider::Provider::read(&config)?,
        );
        assert_eq!(provider.packets.label(), "application-flows");
        #[cfg(all(target_os = "macos", feature = "configured"))]
        assert!(Settings::read(&config).is_err());
        Ok(())
    }

    #[test]
    fn multicast_is_explicit_and_uses_the_original_request_lifetime() -> Result<(), Failure> {
        fn multicast(c: &Configuration) -> Result<Option<Duration>, Failure> {
            match Settings::from_provider(
                gnunet_dns_config::configuration::provider::Provider::read(c)?,
            )
            .packets
            {
                crate::configured::source::Settings::ApplicationFlows(limits) => {
                    Ok(limits.multicast_timeout)
                }
                #[cfg(all(target_os = "macos", feature = "configured"))]
                crate::configured::source::Settings::Daemon(_) => {
                    Err("provider did not select application flows".into())
                }
            }
        }
        let mut config = Configuration::new(Default::default());
        config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
        if multicast(&config)?.is_some() {
            return Err("native multicast was enabled without configuration".into());
        }
        config.set_value(LOCAL, b"NATIVE_MULTICAST_RELAY", Some(b"YES"))?;
        config.set_value(LOCAL, b"REQUEST_HARD_LIFETIME", Some(b"60 s"))?;
        if multicast(&config)? != Some(Duration::from_secs(60)) {
            return Err("native multicast did not use the configured hard lifetime".into());
        }
        Ok(())
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_settings_retain_local_owner_and_group_policy() -> Result<(), Failure> {
    let mut config = Configuration::default();
    config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
    config.set_value(LOCAL, b"WINDOWS_BACKEND", Some(b"WFP"))?;
    config.set_value(b"dns", b"UNIX_MATCH_GID", Some(b"YES"))?;
    let group = Settings::read(&config)?.unix;
    if group.match_uid || !group.match_gid {
        return Err("DNS settings did not retain Windows group access".into());
    }
    config.set_value(b"dns", b"UNIX_MATCH_UID", Some(b"YES"))?;
    let owner = Settings::read(&config)?.unix;
    if !owner.match_uid || !owner.match_gid {
        return Err("DNS settings did not retain Windows owner access".into());
    }
    Ok(())
}
