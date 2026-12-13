use crate::{
    Exit, Failure, FailureCause, NetworkChanges, Node, Ready, Service, communicators, lifecycle,
    names,
};
use gnunet_cadet_host::startup as cadet;
use gnunet_dht_service_host::startup as dht;
use gnunet_gns_service_host::startup::EmbeddedDns as GnsDns;
use gnunet_nat_host::startup as nat;
use gnunet_nse_host::startup as nse;
use gnunet_pils_host::startup as pils;
use gnunet_regex_server_host::startup as regex;
use gnunet_resolver_host::startup as resolver;
use gnunet_service_runtime::{Activation, clock::RuntimeClock};
use gnunet_setu_host::startup as setu;
use gnunet_topology_host::embedded as topology;
use gnunet_transport_peerstore_runtime::startup as transport;
use gnunet_vpn_host::startup as vpn;
use lifecycle::ReadyNotice;
use std::{
    future::{Future, ready},
    io,
    sync::Arc,
};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

impl Node {
    /// Drive the peer on the caller's Tokio reactor with I/O and timers enabled.
    /// Keep this future alive through retirement by completing `stop` instead
    /// of dropping the driver. No background service tasks are detached.
    /// Host network-change hints wake the original interface scan owners.
    pub async fn run(
        self,
        clock: Arc<dyn RuntimeClock>,
        changes: NetworkChanges,
        stop: impl Future<Output = io::Result<()>>,
        on_ready: impl FnOnce(&Ready) -> io::Result<()>,
    ) -> Result<Exit, Failure> {
        let NetworkChanges {
            tcp: tcp_changes,
            udp: udp_changes,
            nat: nat_changes,
            quic: quic_changes,
            http3: http3_changes,
            dht: dht_changes,
            resolver: mut upstream_updates,
        } = changes;
        tokio::runtime::Handle::try_current()
            .map_err(|error| FailureCause::Runtime(io::Error::other(error)))?;
        let deadline = Instant::from_std(self.timing.startup_deadline);
        let (phase, current) = watch::channel(lifecycle::Phase::START);
        let (notices, events) = mpsc::channel(lifecycle::EVENT_CAPACITY);
        let prepared = self.communicators;
        let config = &self.config;
        let socket_policy = self.socket_policy;
        let resolver_clock = clock.clone();
        let (resolver_dns, dns) = match self.resolver {
            crate::ResolverInputs::Datagram(inputs) => {
                let dns = upstream_updates.snapshot_reader();
                let resolver = resolver::EmbeddedDns::Datagram(resolver::DatagramInputs {
                    inputs,
                    endpoints: &[],
                    updates: upstream_updates,
                    socket_policy: socket_policy.clone(),
                });
                (resolver, GnsDns::Datagram(Arc::new(move || dns.snapshot())))
            }
            #[cfg(feature = "system-dns")]
            crate::ResolverInputs::System(system) => {
                (resolver::EmbeddedDns::System(system), GnsDns::System)
            }
        };
        let transport_state = self.state.join("transport-state");
        let key = &self.key;
        let transport_drain = self.timing.transport_drain;
        let mut publication_phase = current.clone();
        let publication_start = async move {
            let running = publication_phase
                .wait_for(|phase| *phase >= lifecycle::Phase::Running)
                .await
                .is_ok_and(|phase| *phase == lifecycle::Phase::Running);
            if !running {
                std::future::pending::<()>().await;
            }
        };

        let resolve = lifecycle::drive(
            Service::Resolver,
            current.clone(),
            notices.clone(),
            async move |stop, mut status| {
                resolver::serve_embedded(
                    resolver::EmbeddedSettings {
                        config,
                        dns: resolver_dns,
                        clock: resolver_clock,
                    },
                    |_| ready(status.publish(ReadyNotice::Local)),
                    stop.wait(),
                    |_| {},
                )
                .await?;
                Ok(())
            },
        );
        let names = names::Local {
            config,
            ipc: &self.ipc,
            state: &self.state,
            clock: &clock,
        };
        let cache = lifecycle::drive(
            Service::Namecache,
            current.clone(),
            notices.clone(),
            async |stop, status| names.cache(stop, status).await,
        );
        let revocations = lifecycle::drive(
            Service::Revocation,
            current.clone(),
            notices.clone(),
            async |stop, status| names.revocations(stop, status).await,
        );
        let resolve_names = lifecycle::drive(
            Service::Gns,
            current.clone(),
            notices.clone(),
            async |stop, status| {
                names
                    .resolve(self.gns_endpoint, dns, socket_policy.clone(), stop, status)
                    .await
            },
        );
        let sign = lifecycle::drive(
            Service::Pils,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                pils::foreground_embedded(
                    pils::EmbeddedStartup {
                        config,
                        activation: Activation::default(),
                        limits: Default::default(),
                    },
                    clock.clone(),
                    async |_, peer| {
                        status.publish(ReadyNotice::Peer(peer))?;
                        Ok(())
                    },
                    stop.wait(),
                    |_| {},
                    |_| Ok(()),
                )
                .await?;
                Ok(())
            },
        );
        let transport = lifecycle::drive(
            Service::Transport,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                transport::foreground_service_with_lifecycle(
                    transport::ServiceStartup {
                        config,
                        activation: Activation::default(),
                        state_directory: transport_state,
                        included_hellos: self.included_hellos,
                        limits: self.transport,
                    },
                    async |_, _, peer| status.publish(ReadyNotice::Peer(peer)),
                    transport::ForegroundLifecycle {
                        stop: stop.wait(),
                        drain_budget_micros: transport_drain,
                        publication_start: transport::PublicationStart::After(publication_start),
                    },
                    |_| {},
                    |_| {},
                    |_| {},
                    clock.clone(),
                )
                .await?;
                Ok(())
            },
        );
        let core = lifecycle::drive(
            Service::Core,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                gnunet_core_host::startup::foreground_with_clock(
                    config,
                    Activation::default(),
                    Default::default(),
                    |_, peer| status.publish(ReadyNotice::Peer(peer.0)),
                    stop.wait(),
                    |_| {},
                    clock.clone(),
                )
                .await?;
                Ok(())
            },
        );
        let nse = lifecycle::drive(
            Service::Nse,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                nse::serve_embedded(
                    nse::EmbeddedSettings {
                        config,
                        endpoints: nse::LocalEndpoints {
                            nse: self.ipc.join("nse"),
                            core: self.ipc.join("core"),
                            pils: self.ipc.join("pils"),
                        },
                        clock: clock.clone(),
                        proof_file: self.state.join("nse-proof"),
                    },
                    stop.wait(),
                    |ready| status.publish(ReadyNotice::Peer(ready.peer)),
                )
                .await?;
                Ok(())
            },
        );
        let topology = lifecycle::drive(
            Service::Topology,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                topology::serve(
                    topology::LocalEndpoints {
                        core: self.ipc.join("core"),
                        pils: self.ipc.join("pils"),
                        peerstore: self.ipc.join("peerstore"),
                        transport: self.ipc.join("transport"),
                    },
                    self.topology,
                    clock.clone(),
                    stop.wait(),
                    |peer| status.publish(ReadyNotice::Peer(peer)),
                )
                .await?;
                Ok(())
            },
        );
        let dht = lifecycle::drive(
            Service::Dht,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                dht::serve_embedded(
                    dht::EmbeddedSettings {
                        config,
                        socket_policy: socket_policy.clone(),
                        changes: dht_changes,
                        endpoints: dht::LocalEndpoints {
                            dht: self.ipc.join("dht"),
                            pils: self.ipc.join("pils"),
                            core: self.ipc.join("core"),
                            peerstore: self.ipc.join("peerstore"),
                            transport: self.ipc.join("transport"),
                            nse: Some(self.ipc.join("nse")),
                        },
                        clock: clock.clone(),
                    },
                    stop.wait(),
                    |ready| status.publish(ReadyNotice::Peer(ready.peer)),
                )
                .await?;
                Ok(())
            },
        );
        let cadet = lifecycle::drive(
            Service::Cadet,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                cadet::serve_embedded(
                    cadet::EmbeddedSettings {
                        config,
                        endpoints: cadet::LocalEndpoints {
                            cadet: self.ipc.join("cadet"),
                            pils: self.ipc.join("pils"),
                            core: self.ipc.join("core"),
                            transport: self.ipc.join("transport"),
                            dht: Some(self.ipc.join("dht")),
                        },
                        monotime_file: self.state.join("cadet-monotime"),
                        clock: clock.clone(),
                    },
                    stop.wait(),
                    |ready| status.publish(ReadyNotice::Peer(ready.peer)),
                )
                .await?;
                Ok(())
            },
        );
        let setu = lifecycle::drive(
            Service::Setu,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                setu::serve_local(
                    &self.setu,
                    setu::LocalEndpoints {
                        setu: self.ipc.join("setu"),
                        cadet: self.ipc.join("cadet"),
                    },
                    clock.clone(),
                    stop.wait(),
                    || status.publish(ReadyNotice::Local),
                )
                .await
            },
        );
        let nat = lifecycle::drive(
            Service::Nat,
            current.clone(),
            notices.clone(),
            async |stop, mut status| {
                nat::serve_embedded(
                    nat::EmbeddedSettings {
                        config,
                        clock: clock.clone(),
                        reversal: self.nat_reversal,
                        changes: nat_changes,
                        socket_policy: socket_policy.clone(),
                    },
                    |_| status.publish(ReadyNotice::Local),
                    stop.wait(),
                    |_| {},
                )
                .await?;
                Ok(())
            },
        );
        let vpn_enabled = self.vpn.is_some();
        let regex_path = self
            .vpn
            .as_ref()
            .and_then(|vpn| match &vpn.endpoints.discovery {
                vpn::DiscoveryEndpoint::Regex(endpoint) => Some(endpoint.clone()),
                vpn::DiscoveryEndpoint::Configured => None,
            });
        let regex_enabled = regex_path.is_some();
        let discover = async {
            if let Some(endpoint) = regex_path {
                lifecycle::drive(
                    Service::Regex,
                    current.clone(),
                    notices.clone(),
                    async |stop, mut status| {
                        regex::serve_embedded(
                            regex::EmbeddedSettings {
                                config,
                                endpoints: regex::LocalEndpoints {
                                    regex: endpoint,
                                    dht: self.ipc.join("dht"),
                                    pils: self.ipc.join("pils"),
                                },
                                clock: clock.clone(),
                            },
                            stop.wait(),
                            |ready| status.publish(ReadyNotice::Peer(ready.peer)),
                        )
                        .await?;
                        Ok(())
                    },
                )
                .await;
            }
        };
        let vpn = async {
            if let Some(application) = self.vpn {
                lifecycle::drive(
                    Service::Vpn,
                    current.clone(),
                    notices.clone(),
                    async |stop, mut status| {
                        vpn::serve_embedded(
                            vpn::EmbeddedSettings {
                                settings: application.settings,
                                endpoints: application.endpoints,
                                clock: clock.clone(),
                                provider: application.provider,
                            },
                            stop.wait(),
                            || status.publish(ReadyNotice::Local),
                        )
                        .await?;
                        Ok(())
                    },
                )
                .await;
            }
        };
        let optional = lifecycle::OptionalServices {
            regex: regex_enabled,
            vpn: vpn_enabled,
            tcp: prepared.tcp.is_some(),
            udp: prepared.udp.is_some(),
            quic: prepared.quic.is_some(),
            http3: prepared.http3.is_some(),
            #[cfg(unix)]
            unix: prepared.unix.is_some(),
            #[cfg(not(unix))]
            unix: false,
        };
        let native = communicators::Runtime {
            config,
            key,
            state: &self.state,
            ipc: &self.ipc,
            clock: &clock,
            socket_policy: &socket_policy,
        };
        let tcp = native.tcp(prepared.tcp, tcp_changes, current.clone(), notices.clone());
        let udp = native.udp(prepared.udp, udp_changes, current.clone(), notices.clone());
        let raw_quic = native.quic(
            prepared.quic,
            quic_changes,
            current.clone(),
            notices.clone(),
        );
        let http3 = native.quic(
            prepared.http3,
            http3_changes,
            current.clone(),
            notices.clone(),
        );
        #[cfg(unix)]
        let unix = communicators::unix::drive(
            prepared.unix,
            &self.ipc,
            &clock,
            current.clone(),
            notices.clone(),
        );
        let supervise = lifecycle::supervise(phase, events, deadline, optional, stop, on_ready);
        let services = lifecycle::join_drivers([
            resolve,
            cache,
            sign,
            transport,
            nat,
            core,
            nse,
            topology,
            dht,
            cadet,
            setu,
            Box::pin(discover),
            Box::pin(vpn),
            revocations,
            resolve_names,
            Box::pin(tcp),
            Box::pin(udp),
            Box::pin(raw_quic),
            Box::pin(http3),
            #[cfg(unix)]
            Box::pin(unix),
        ])
        .map_err(FailureCause::Runtime)?;
        let (result, ()) = tokio::join!(biased; supervise, services);
        result
    }
}
