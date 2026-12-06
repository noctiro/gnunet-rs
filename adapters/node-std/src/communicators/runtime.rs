//! Attach each network communicator to the node's existing services.
use crate::{
    Service,
    lifecycle::{self, Notice, Phase, ReadyNotice},
};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_service_runtime::{
    clock::RuntimeClock, network::SocketPolicy, network_change::NetworkChanges,
};
use gnunet_tcp_communicator_runtime::startup as tcp;
use gnunet_udp_communicator_runtime as udp;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

pub(crate) struct Runtime<'node> {
    pub(crate) config: &'node Configuration,
    pub(crate) key: &'node Path,
    pub(crate) state: &'node Path,
    pub(crate) ipc: &'node Path,
    pub(crate) clock: &'node Arc<dyn RuntimeClock>,
    pub(crate) socket_policy: &'node SocketPolicy,
}

impl Runtime<'_> {
    pub(super) fn endpoint(&self, service: &str) -> EndpointSource {
        EndpointSource::unix_with_clock(self.ipc.join(service), self.clock.clone())
    }

    pub(crate) async fn tcp(
        &self,
        ingress: Option<tcp::LocalIngress>,
        changes: NetworkChanges,
        phase: watch::Receiver<Phase>,
        notices: mpsc::Sender<Notice>,
    ) {
        let Some(ingress) = ingress else { return };
        lifecycle::drive(Service::Tcp, phase, notices, async |stop, mut status| {
            tcp::foreground_local_with_clock(
                tcp::LocalStartup {
                    config: self.config,
                    ingress,
                    socket_policy: self.socket_policy.clone(),
                    state_directory: self.state.join("tcp-state"),
                    local_key: tcp::LocalKeyCapability {
                        ikm_file: self.key.to_owned(),
                    },
                    limits: Default::default(),
                    network_changes: changes,
                },
                |listeners, peer| {
                    status.publish(ReadyNotice::Tcp {
                        peer,
                        endpoints: listeners.addresses().to_vec(),
                    })
                },
                stop.wait(),
                |_| {},
                |_| {},
                |_| {},
                self.clock.clone(),
            )
            .await?;
            Ok(())
        })
        .await;
    }

    pub(crate) async fn udp(
        &self,
        ingress: Option<udp::LocalIngress>,
        changes: NetworkChanges,
        phase: watch::Receiver<Phase>,
        notices: mpsc::Sender<Notice>,
    ) {
        let Some(ingress) = ingress else { return };
        lifecycle::drive(Service::Udp, phase, notices, async |stop, mut status| {
            udp::serve_embedded(
                udp::EmbeddedSettings {
                    config: self.config,
                    ingress,
                    private_key: self.key,
                    replay_directory: &self.state.join("udp-state"),
                    clock: self.clock.clone(),
                    network_changes: changes,
                    socket_policy: self.socket_policy.clone(),
                },
                |ready| {
                    status.publish(ReadyNotice::Udp {
                        peer: ready.peer,
                        endpoints: ready.addresses,
                    })
                },
                stop.wait(),
            )
            .await?;
            Ok(())
        })
        .await;
    }
}
