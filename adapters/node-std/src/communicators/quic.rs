//! Attach QUIC and HTTP/3 to the node's original local services.
use super::{IpListenerSelection, Runtime};
use crate::{QuicBindings, Service, lifecycle};
use gnunet_config::Configuration;
use gnunet_quic_communicator_host::{
    Profile, Sources,
    embedded::{self, Configured},
};
use gnunet_service_runtime::network_change::NetworkChanges;
use std::error::Error;
use tokio::sync::{mpsc, watch};

pub(super) fn prepare(
    config: &Configuration,
    profile: Profile,
    selection: IpListenerSelection<QuicBindings>,
) -> Result<Option<Configured>, Box<dyn Error>> {
    match selection {
        IpListenerSelection::Disabled => Ok(None),
        IpListenerSelection::Configured => Configured::read_if_bound(config, profile),
        IpListenerSelection::Explicit(bindings) => {
            Configured::read_with_bindings(config, profile, bindings).map(Some)
        }
    }
}

impl Runtime<'_> {
    pub(crate) async fn quic(
        &self,
        configured: Option<Configured>,
        network_changes: NetworkChanges,
        phase: watch::Receiver<lifecycle::Phase>,
        notices: mpsc::Sender<lifecycle::Notice>,
    ) {
        let Some(configured) = configured else {
            return;
        };
        let profile = configured.profile();
        let service = match profile {
            Profile::Raw => Service::Quic,
            Profile::Http3 => Service::Http3,
        };
        lifecycle::drive(service, phase, notices, async move |stop, mut status| {
            let sources = Sources {
                transport: self.endpoint("transport"),
                pils: self.endpoint("pils"),
                nat: Some(self.endpoint("nat")),
            };
            embedded::serve_configured(
                configured,
                sources,
                network_changes,
                self.socket_policy.clone(),
                |ready| {
                    let endpoints = ready.addresses;
                    let notice = match ready.profile {
                        Profile::Raw => lifecycle::ReadyNotice::Quic {
                            peer: ready.peer,
                            endpoints,
                        },
                        Profile::Http3 => lifecycle::ReadyNotice::Http3 {
                            peer: ready.peer,
                            endpoints,
                        },
                    };
                    status.publish(notice)
                },
                stop.wait(),
                |_| {},
            )
            .await?;
            Ok(())
        })
        .await;
    }
}
