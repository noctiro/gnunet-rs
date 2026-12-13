//! Same FS protocol/storage/peer owners under standard SERVICE startup.
mod datastore;
mod gap;

use self::datastore::DatastoreSlot;
use crate::{
    Cause, peer,
    settings::{Settings, filled},
};
use gnunet_cadet_host::{
    ChannelSlot as CadetChannelSlot, Client as CadetClient, Instance as CadetInstance,
    Limits as CadetLimits, PortSlot as CadetPortSlot,
};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_core_client_host::Instance as CoreInstance;
use gnunet_dht_client_host::Instance as DhtInstance;
use gnunet_fs::gap as gap_pure;
use gnunet_fs::service::{self as pure, ClientSlot, QuerySlot};
use gnunet_fs_host::{
    index::Index,
    server::{
        self, Event, Ports, Progress, Server,
        cadet::{Limits as RouteLimits, Router},
        cadet_server::{
            Server as ServingServer,
            source::{self, Datastore as ServingSource},
        },
        dht::{Limits as DhtRouteLimits, Router as DhtRouter},
        gap::{
            Accounting, CoreSetup, PrivacySlots, ProtocolState, RespectInstance,
            Router as GapRouter, RoutingSlots, storage as GapStorage,
        },
        peers::{Backend, Deferred, Pair},
        ports::{
            Datastore, PilsSigner,
            maintenance_store::{Datastore as MaintenanceStore, Port as MaintenancePort},
        },
    },
};
use gnunet_pils::{HelloLimits, client::Instance as PilsInstance};
use gnunet_pils_host::client::{Client as PilsClient, Limits as PilsLimits};
use gnunet_program_host::{
    broker::ResolverCleanup, reporting::Reporter, shared_clock::SharedClock,
};
use gnunet_resolver_broker::{LiveConfiguration, broker, native_profile};
use gnunet_service_runtime::{
    BoundListeners, accepted::SocketEvent, clock::RuntimeClock, private_parents,
};
use gnunet_service_startup::{ControlReceiver, StopError, StopSignals};
use gnunet_types::Error as ProtocolError;
use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io::{self, Write},
    sync::Arc,
    task::Poll,
};

#[derive(Debug)]
struct ServiceFailure(Arc<server::Error>);
impl fmt::Display for ServiceFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0.as_ref(), formatter)
    }
}
impl Error for ServiceFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}
fn observe(event: Event, reports: &Reporter) {
    match event {
        Event::Socket(SocketEvent::Failed(error)) if error.is_emfile() => {}
        Event::Socket(SocketEvent::Failed(error)) => {
            reports.warning("fs.socket.failed", format_args!("FS socket: {error:?}"))
        }
        Event::Socket(event) => {
            reports.debug("fs.socket.activity", format_args!("FS socket: {event:?}"))
        }
        Event::Rejected(address) => reports.warning(
            "fs.client.rejected",
            format_args!("FS rejected: {address:?}"),
        ),
        Event::Fault { client, cause } => reports.warning(
            "fs.client.fault",
            format_args!("FS client {client:?}: {cause}"),
        ),
        Event::ClientClosed(_) | Event::Skipped { .. } => {}
    }
}

mod diagnostics;
use diagnostics::{
    Failures, InboundDiagnostics, InboundState, Stage, Terminal, collect_inbound_close,
    observe_inbound,
};
pub(super) struct Inputs<'a> {
    pub config: &'a Configuration,
    pub settings: &'a Settings,
    pub bound: &'a BoundListeners,
    pub parent: Option<ControlReceiver>,
    pub clock: SharedClock,
    pub reports: Reporter,
    pub cleanup: &'a mut ResolverCleanup,
}

pub(super) async fn run<Ready: Future<Output = Result<(), crate::Cause>>>(
    input: Inputs<'_>,
    notify_ready: impl FnOnce() -> Ready,
) -> Result<(), crate::Cause> {
    let Inputs {
        config,
        settings,
        bound,
        parent,
        clock: shared_clock,
        reports,
        cleanup,
    } = input;
    let mut signals = StopSignals::new(parent)?;
    if reports.failed() {
        return Ok(());
    }
    let early_stop = poll_fn(|cx| {
        reports.register(cx);
        Poll::Ready(
            match signals.poll_stop(cx).map_err(StopError::into_source) {
                Poll::Ready(result) => result.map(|()| true),
                Poll::Pending => Ok(false),
            },
        )
    })
    .await?;
    if early_stop {
        return Ok(());
    }
    private_parents(&settings.directory)?;
    let index = Index::open(&settings.directory, settings.index)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(shared_clock.clone());
    let live = LiveConfiguration::new(config.duplicate()?);
    let (context, resolver) = broker::<16, 256>(
        live.clone(),
        Default::default(),
        native_profile()?,
        clock.clone(),
    )?;
    let mut resolver = cleanup.attach(resolver, "fs.resolver.activity");
    let datastore_source =
        || EndpointSource::live(live.clone(), b"datastore", context.resolution_context());
    let datastore_timeout = settings.datastore_timeout;
    let io_slice_bytes = settings.native.io_slice_bytes;
    let pils_source = EndpointSource::live(live.clone(), b"pils", context.resolution_context());
    let mut cadet_instance = CadetInstance::new();
    let mut cadet_ports = [];
    let mut cadet_channels = filled(
        settings.direct_cadet.map_or(0, |_| settings.queries),
        CadetChannelSlot::new(),
    )?;
    let direct = if let Some(timeout) = settings.direct_cadet {
        let client = CadetClient::new(
            &mut cadet_instance,
            EndpointSource::live(live.clone(), b"cadet", context.resolution_context()),
            &mut cadet_ports,
            &mut cadet_channels,
            CadetLimits {
                io_slice_bytes: settings.native.io_slice_bytes,
                ..CadetLimits::default()
            },
        )?;
        Some(Router::new(
            client,
            RouteLimits {
                routes: settings.queries,
                timeout,
            },
        )?)
    } else {
        None
    };
    // One explicit one-slot DATASTORE source selects only actual anonymity0
    // type9 rows for background DHT advertisement. No index worker is needed.
    let mut dht_publication_ds = DatastoreSlot::new();
    let dht_publication_source = MaintenanceStore::new(
        dht_publication_ds.client(datastore_source(), datastore_timeout, io_slice_bytes)?,
        datastore_timeout,
    )
    .map_err(|error| error as Box<dyn Error>)?;
    // Non-anonymous search and publication share one real DHT client/reader,
    // the same explicit broker/clock and no hidden service or worker.
    let mut dht_instance = DhtInstance::new();
    let mut dht = DhtRouter::new(
        &mut dht_instance,
        EndpointSource::live(live.clone(), b"dht", context.resolution_context()),
        DhtRouteLimits {
            routes: settings.queries,
            known_hashes: settings.seen_per_query,
            block_bytes: settings.protocol.max_block_bytes,
            timeout: settings.dht_timeout,
            io_slice_bytes: settings.native.io_slice_bytes,
        },
    )?;
    dht.install_publisher(
        Box::new(dht_publication_source),
        gnunet_fs_host::server::dht::publication::Limits::default(),
    )?;
    let direct = Some(Pair::non_anonymous(direct, Some(dht), settings.queries)?);
    // Caller-owned finite GAP state. No socket, worker or index is opened
    // by these buffers; all references remain outside the peer provider.
    let mut gap_core_instance = CoreInstance::new();
    let mut gap_instance = gap_pure::Instance::new();
    let mut gap_storage_instance = gap_pure::storage::Instance::new();
    let mut gap_privacy_instance = gap_pure::privacy::Instance::new();
    let mut respect_instance = RespectInstance::new();
    let mut gap_ds = DatastoreSlot::new();
    let mut gap_storage_ds = DatastoreSlot::new();
    let mut gap_backing = settings.gap.map(gap::Buffers::new).transpose()?;
    let gap_local = if let Some(backing) = &mut gap_backing {
        let gap_config = backing.config;
        let state = ProtocolState::new(
            RoutingSlots {
                instance: &mut gap_instance,
                neighbors: &mut backing.neighbors,
                routes: &mut backing.routes,
                paths: &mut backing.paths,
                output: &mut backing.output,
                limits: gap_config.pure,
            },
            PrivacySlots {
                instance: &mut gap_privacy_instance,
                credits: &mut backing.credits,
                intents: &mut backing.intents,
                limits: gap_config.privacy,
            },
        )?;
        let datastore = Datastore::new(
            gap_ds.client(datastore_source(), datastore_timeout, io_slice_bytes)?,
            datastore_timeout,
        )?;
        // GAP keeps peer migration control even without local storage work.
        // Only cache PUTs and replication selections need the second connection.
        let limits = gap_config.storage.limits();
        let port: Option<Box<dyn MaintenancePort + '_>> = if limits.uses_datastore() {
            let port = MaintenanceStore::new(
                gap_storage_ds.client(datastore_source(), datastore_timeout, io_slice_bytes)?,
                datastore_timeout,
            )
            .map_err(|e| e as Box<dyn Error>)?;
            Some(Box::new(port))
        } else {
            None
        };
        let storage = GapStorage::Setup {
            instance: &mut gap_storage_instance,
            peers: &mut backing.storage_peers,
            cache: &mut backing.cache,
            migration: &mut backing.migration,
            limits,
            port,
            resolver: None,
        };
        let endpoint = EndpointSource::live(live.clone(), b"core", context.resolution_context());
        let respect =
            EndpointSource::live(live.clone(), b"peerstore", context.resolution_context());
        Some((gap_config, state, datastore, storage, endpoint, respect))
    } else {
        None
    };
    let mut local_ds = DatastoreSlot::new();
    let datastore = Datastore::new(
        local_ds.client(datastore_source(), datastore_timeout, io_slice_bytes)?,
        datastore_timeout,
    )?;
    let mut pils_instance = PilsInstance::new();
    let signer = PilsSigner::new(PilsClient::<32>::new(
        &mut pils_instance,
        pils_source,
        settings.pils_profile,
        PilsLimits {
            pending_operations: 1,
            io_slice_bytes: settings.native.io_slice_bytes,
            ..PilsLimits::default()
        },
        HelloLimits {
            maximum_input_bytes: 65535,
            maximum_address_bytes: 65535,
            maximum_addresses: 128,
        },
    )?)?;
    // Independent ordinary IPC owners; no second store backend or Index.
    // Allocate native buffers only when inbound serving was selected.
    let mut serving_cadet_id = CadetInstance::new();
    let mut serving_ports = [CadetPortSlot::new(); 1];
    let mut serving_channels = filled(
        if let Some(serve) = &settings.serving {
            serve
                .limits
                .channels
                .checked_add(1)
                .ok_or(ProtocolError::Capacity)?
        } else {
            0
        },
        CadetChannelSlot::new(),
    )?;
    let mut serving_ds = DatastoreSlot::new();
    let serving_parts = if let Some(serve) = &settings.serving {
        let datastore = Datastore::new(
            serving_ds.client(datastore_source(), datastore_timeout, io_slice_bytes)?,
            datastore_timeout,
        )?;
        let client = CadetClient::new(
            &mut serving_cadet_id,
            EndpointSource::live(live.clone(), b"cadet", context.resolution_context()),
            &mut serving_ports,
            &mut serving_channels,
            CadetLimits {
                io_slice_bytes: settings.native.io_slice_bytes,
                ..CadetLimits::default()
            },
        )?;
        Some((serve, client, datastore))
    } else {
        None
    };
    let mut fs_instance = pure::Instance::new();
    let mut clients = filled(settings.clients, ClientSlot::default())?;
    let mut queries = Vec::new();
    queries
        .try_reserve_exact(settings.queries)
        .map_err(|_| ProtocolError::Capacity)?;
    queries.resize_with(settings.queries, || {
        QuerySlot::lazy(settings.seen_per_query)
    });
    let protocol = pure::Service::new(
        &mut fs_instance,
        &mut clients,
        &mut queries,
        settings.protocol,
    )?;
    let mut server = Server::new(
        protocol,
        Ports {
            datastore,
            signer,
            peers: Deferred::new(),
            index,
            clock,
        },
        settings.native,
        settings.options.clone(),
        settings.access,
    )
    .map_err(|error| Box::new(ServiceFailure(error)) as Box<dyn Error>)?;
    let mut failures = Failures::new(reports.clone());
    let mut diagnostics = InboundDiagnostics::default();
    let mut startup_ok = true;
    // The Server now owns the sole real index worker. Its original weak
    // resolution port is passed to the factory; no temporary fake resolver
    // or second Index/WAL is created. Failure leaves this Server owned so
    // the common shutdown path still actually joins that original worker.
    let query_capacity = settings.queries;
    let gap_core_instance = &mut gap_core_instance;
    let respect_instance = &mut respect_instance;
    if let Err(error) = server.initialize_peers(move |resolver, server_clock| {
        let gap =
            if let Some((
                gap_config,
                protocol,
                datastore,
                mut storage,
                gap_endpoint,
                respect_endpoint,
            )) = gap_local
            {
                if !Arc::ptr_eq(&gap_endpoint.clock(), &server_clock) {
                    return Err(server::gap::Error::SourceInitialization(
                        source::Failure::service(ProtocolError::Conflict),
                    )
                    .into_provider_failure());
                }
                if storage.limits.pushing {
                    storage.resolver = Some(resolver.clone());
                }
                Some(
                    GapRouter::<_, _, { peer::CORE_PEERS }, { peer::CORE_SENDS }>::new(
                        CoreSetup {
                            instance: gap_core_instance,
                            endpoint: gap_endpoint,
                            order: peer::class_order(),
                            limits: gap_config.core,
                        },
                        protocol,
                        Accounting::Peerstore {
                            instance: respect_instance,
                            endpoint: respect_endpoint,
                        },
                        Some(storage),
                        move |_| {
                            ServingSource::new(datastore, Some(resolver), gap_config.source)
                                .map_err(source::Failure::operation)
                        },
                        peer::Entropy,
                        gap_config.native,
                    )
                    .map_err(server::gap::Error::into_provider_failure)?,
                )
            } else {
                None
            };
        Pair::discovery(direct, gap, query_capacity).map_err(server::ProviderFailure::operation)
    }) {
        failures.record(Stage::Main, Box::new(ServiceFailure(error)));
        startup_ok = false;
    }
    // The independent inbound owner also receives a weak port from that
    // exact same worker, after the peer factory initialized successfully.
    let mut inbound = match if startup_ok {
        serving_parts
    } else {
        drop(serving_parts);
        None
    } {
        Some((serve, client, datastore)) => {
            let built = server
                .on_demand_resolver()
                .map_err(|error| Box::new(ServiceFailure(error)) as Cause)
                .and_then(|resolver| {
                    let source = ServingSource::new(datastore, Some(resolver), serve.source)?;
                    ServingServer::new(client, source, serve.limits)
                        .map_err(|error| Box::new(error) as Cause)
                });
            match built {
                Ok(owner) => Some(owner),
                Err(error) => {
                    failures.record(Stage::Main, error);
                    startup_ok = false;
                    None
                }
            }
        }
        None => None,
    };
    let listeners = bound.listeners();
    let shutdown = poll_fn(|cx| {
        reports.register(cx);
        if reports.failed() {
            return Poll::Ready(Ok(()));
        }
        signals.poll_stop(cx).map_err(StopError::into_source)
    });
    let mut shutdown = std::pin::pin!(shutdown);
    if startup_ok {
        let ready = if reports.failed() {
            Err(io::Error::other(
                "FS selected Logger failed before readiness",
            ))
        } else {
            let mut out = io::stdout().lock();
            let gap_storage = settings.gap.map(|gap| gap.storage.limits());
            writeln!(
                out,
                "READY fs {} route-backend={} serve-backend={} gap-policy={} gap-delay={} content-caching={} content-pushing={}",
                settings.directory.display(),
                match (settings.direct_cadet.is_some(), settings.gap.is_some()) {
                    (true, true) => "direct-cadet+dht+gap-core-fs-cover-budget",
                    (false, true) => "dht+gap-core-fs-cover-budget",
                    (true, false) => "direct-cadet+dht",
                    (false, false) => "dht",
                },
                if settings.serving.is_some() {
                    "cadet"
                } else {
                    "disabled"
                },
                if settings.gap.is_some() {
                    "local-core-cover-budget"
                } else {
                    "disabled"
                },
                settings.gap.is_some_and(|gap| gap.privacy.randomized_delays),
                gap_storage.is_some_and(|limits| limits.caching),
                gap_storage.is_some_and(|limits| limits.pushing),
            )
            .and_then(|()| out.flush())
        };
        let ready = match ready {
            Ok(()) => notify_ready().await,
            Err(error) => Err(Box::new(error) as crate::Cause),
        };
        match ready {
            Ok(()) => {}
            Err(error) => {
                failures.record(Stage::Main, error);
                startup_ok = false;
            }
        }
    }
    if reports.failed() {
        startup_ok = false;
    }
    let mut resolver_alive = true;
    let mut local_stopped = false;
    let mut inbound_broken = false;
    let mut turn = 0_u8;
    if startup_ok {
        loop {
            let stop = {
                let mut driving = std::pin::pin!(
                    server.drive(&listeners, None, |event| observe(event, &reports))
                );
                poll_fn(|cx| {
                    if let Poll::Ready(result) = shutdown.as_mut().poll(cx) {
                        if let Err(error) = result {
                            failures.record(Stage::Main, error);
                        }
                        return Poll::Ready(true);
                    }
                    let mut ready = false;
                    let mut stop = false;
                    // Each original owner receives exactly one bounded poll
                    // even if another owner was already ready this turn.
                    for offset in 0..3 {
                        if reports.failed(){stop=true;break;}
                        match (turn + offset) % 3 {
                            0 => {
                                if let Poll::Ready(progress) = driving.as_mut().poll(cx) {
                                    ready = true;
                                    if progress == Progress::Stopped {
                                        local_stopped = true;
                                        stop = true;
                                    }
                                }
                            }
                            1 => {
                                if let Some(owner) = &mut inbound {
                                    match owner.poll(cx, None) {
                                        Poll::Pending => {}
                                        Poll::Ready(Err(error)) => {
                                            failures.record(Stage::Main, Box::new(error));
                                            inbound_broken = true;
                                            ready = true;
                                            stop = true;
                                        }
                                        Poll::Ready(Ok(step)) => {
                                            ready = true;
                                            match observe_inbound(step, &mut diagnostics,&reports) {
                                                Ok(InboundState::Running) => {}
                                                Ok(state) => {
                                                    inbound_broken = state == InboundState::Closed;
                                                    failures.record(Stage::Main, Box::new(io::Error::other(
                                                        "inbound serving stopped before shutdown request",
                                                    )));
                                                    stop = true;
                                                }
                                                Err(error) => {
                                                    failures.record(Stage::Main, error);
                                                    stop = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            2 if resolver_alive && !reports.failed() => match resolver.poll(cx, &reports, None) {
                                Poll::Pending => {}
                                Poll::Ready(Ok(_)) => ready = true,
                                Poll::Ready(Err(error)) => {
                                    failures.record(Stage::Main, Box::new(error));
                                    resolver_alive = false;
                                    resolver.close();
                                    ready = true;
                                    stop = true;
                                }
                            },
                            _ => {}
                        }
                    }
                    if ready || stop {
                        turn = (turn + 1) % 3;
                        Poll::Ready(stop)
                    } else {
                        Poll::Pending
                    }
                }).await
            };
            if stop {
                break;
            }
        }
    }

    // Stop admission on both frontends. The LocalServer worker stays alive
    // until inbound source jobs have produced their actual terminal result.
    server.request_shutdown();
    if let Some(owner) = &mut inbound {
        owner.request_shutdown();
    }
    let mut inbound_drained = inbound.is_none();
    let mut inbound_done = inbound.is_none() || inbound_broken;
    while !inbound_done {
        if reports.failed() && resolver_alive {
            resolver.close();
            resolver_alive = false;
        }
        let mut driving = std::pin::pin!(server.drive(&[], None, |event| observe(event, &reports)));
        poll_fn(|cx| {
            let mut ready = false;
            for offset in 0..3 {
                match (turn + offset) % 3 {
                    0 if !local_stopped => {
                        if let Poll::Ready(progress) = driving.as_mut().poll(cx) {
                            ready = true;
                            local_stopped = progress == Progress::Stopped;
                        }
                    }
                    1 if !inbound_done => {
                        if let Some(owner) = &mut inbound {
                            match owner.poll(cx, None) {
                                Poll::Pending => {}
                                Poll::Ready(Err(error)) => {
                                    failures.record(Stage::Drain, Box::new(error));
                                    inbound_broken = true;
                                    inbound_done = true;
                                    ready = true;
                                }
                                Poll::Ready(Ok(step)) => {
                                    ready = true;
                                    match observe_inbound(step, &mut diagnostics, &reports) {
                                        Ok(InboundState::Running) => {}
                                        Ok(InboundState::Quiesced) => {
                                            inbound_done = true;
                                            inbound_drained = true;
                                        }
                                        Ok(InboundState::Closed) => {
                                            failures.record(Stage::Drain, Box::new(io::Error::other(
                                                "inbound native owner closed before source drain",
                                            )));
                                            inbound_broken = true;
                                            inbound_done = true;
                                        }
                                        Err(error) => failures.record(Stage::Drain, error),
                                    }
                                }
                            }
                        }
                    }
                    2 if resolver_alive && !reports.failed() => {
                        match resolver.poll(cx, &reports, None) {
                            Poll::Pending => {}
                            Poll::Ready(Ok(_)) => ready = true,
                            Poll::Ready(Err(error)) => {
                                failures.record(Stage::ResolverDrive, Box::new(error));
                                resolver_alive = false;
                                resolver.close();
                                ready = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if ready {
                turn = (turn + 1) % 3;
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    // On a fatal native poll refusal, physically retire both original
    // owners. Closed.pending_query explicitly records an unobserved source
    // terminal; close Ok must never be relabeled as an actual GET success.
    let inbound_report = inbound.as_ref().map(|owner| owner.report());
    if let Some(owner) = &mut inbound {
        collect_inbound_close(owner.close(), &mut failures, &reports);
    }
    drop(inbound);

    // Only now may LocalServer.shutdown join the one existing index worker.
    // Poll the same Resolver independently even if local cleanup was ready;
    // a Resolver failure cannot short-circuit actual worker joining.
    let report = {
        let mut closing = std::pin::pin!(server.shutdown(|event| observe(event, &reports)));
        loop {
            if reports.failed() && resolver_alive {
                resolver.close();
                resolver_alive = false;
            }
            let selected = {
                poll_fn(|cx| {
                    let mut ready = false;
                    let mut completed = None;
                    for offset in 0..2 {
                        match (turn + offset) % 2 {
                            0 => {
                                if let Poll::Ready(report) = closing.as_mut().poll(cx) {
                                    completed = Some(report);
                                    ready = true;
                                }
                            }
                            1 if resolver_alive && !reports.failed() => {
                                match resolver.poll(cx, &reports, None) {
                                    Poll::Pending => {}
                                    Poll::Ready(Ok(_)) => ready = true,
                                    Poll::Ready(Err(error)) => {
                                        failures.record(Stage::ResolverDrive, Box::new(error));
                                        resolver_alive = false;
                                        resolver.close();
                                        ready = true;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if ready {
                        turn = (turn + 1) % 2;
                        Poll::Ready(completed)
                    } else {
                        Poll::Pending
                    }
                })
                .await
            };
            if let Some(report) = selected {
                break report;
            }
        }
    };
    if let Some(cause) = &report.failure {
        failures.record(Stage::LocalClose, Box::new(ServiceFailure(cause.clone())));
    }
    if !report.worker_quiesced {
        failures.record(
            Stage::WorkerJoin,
            Box::new(io::Error::other(
                "FS index worker did not reach actual native quiescence",
            )),
        );
    }
    if let Some(error) = resolver.retire() {
        failures.record(Stage::ResolverClose, error);
    }
    let peer_causes = server
        .peer_router()
        .get()
        .map_or([None, None, None], |peers| {
            [
                peers.failure(Backend::Direct).cloned().or_else(|| {
                    peers
                        .direct()
                        .and_then(|direct| direct.failure(Backend::Direct))
                        .cloned()
                }),
                peers.failure(Backend::Gap).cloned(),
                peers
                    .direct()
                    .and_then(|direct| direct.failure(Backend::Dht))
                    .cloned(),
            ]
        });
    let peer_summary = server.peer_router().get().map(|peers| {
        for failure in peer_causes.iter().flatten() {
            reports.warning(
                "fs.inbound.observation",
                format_args!("fs peer backend retirement: {failure}"),
            );
        }
        (
            peers
                .direct()
                .and_then(|direct| direct.direct())
                .map(peer::direct_summary),
            peers.gap().map(peer::summary),
            peers
                .direct()
                .and_then(|direct| direct.dht())
                .map(|dht| (dht.report(), dht.publication_report())),
        )
    });
    reports.debug("fs.stopped",format_args!("FS actual stop={report:?} inbound={inbound_report:?} inbound-drained={inbound_drained} inbound-forced-retirement={inbound_broken} diagnostics={diagnostics:?} peers={peer_summary:?}"));
    if let Some(error) = reports.take_error() {
        failures.record(Stage::Logging, Box::new(error));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        failures.terminal = Some(Terminal {
            local: report,
            inbound: inbound_report,
            inbound_drained,
            inbound_broken,
            diagnostics,
            peers: peer_causes,
        });
        Err(Box::new(failures))
    }
}
