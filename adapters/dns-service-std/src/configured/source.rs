//! Packet provisioning for each configured host, separate from interception.
use crate::{PacketSource, Upstream, configured::Failure};
#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
use gnunet_config::Configuration;
use std::net::IpAddr;

#[cfg(all(
    feature = "configured",
    not(any(target_os = "ios", target_os = "visionos"))
))]
mod daemon;
pub(super) enum Settings {
    #[cfg(all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    ))]
    Daemon(daemon::Settings),
    #[cfg(apple_dns_proxy)]
    ApplicationFlows(crate::FlowLimits),
}

impl Settings {
    #[cfg(all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    ))]
    pub(super) fn for_daemon(
        c: &Configuration,
        common: &gnunet_dns_config::configuration::Common,
    ) -> Result<Self, Failure> {
        daemon::read(
            c,
            common.native.io_slice_bytes,
            common.grace,
            common.exit.ip(),
        )
        .map(Self::Daemon)
    }

    pub(super) fn label(&self) -> &'static str {
        match self {
            #[cfg(all(
                feature = "configured",
                not(any(target_os = "ios", target_os = "visionos"))
            ))]
            Self::Daemon(settings) => settings.label(),
            #[cfg(apple_dns_proxy)]
            Self::ApplicationFlows(_) => "application-flows",
        }
    }

    pub(super) async fn open<'id>(
        self,
        upstream: &mut Upstream,
        exit: IpAddr,
    ) -> Result<PacketSource<'id>, Failure> {
        match self {
            #[cfg(all(
                feature = "configured",
                not(any(target_os = "ios", target_os = "visionos"))
            ))]
            Self::Daemon(settings) => settings.open(upstream, exit).await,
            #[cfg(apple_dns_proxy)]
            Self::ApplicationFlows(limits) => {
                let _ = (upstream, exit);
                Ok(PacketSource::application_flows(limits)?)
            }
        }
    }
}
