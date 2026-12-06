//! Startup and shutdown of a CADET service on a caller-driven runtime.
mod control;
mod drive;
mod identity;
mod local;
mod peer;
#[cfg(feature = "program")]
pub mod program;
mod reports;
mod resolver;
mod settings;
mod statistics;

use self::{
    control::Control,
    drive::{Failures, Inputs, Stage},
    reports::Reports,
    resolver::Resolver,
    settings::Settings,
};
use crate::server::Report;
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_native::filesystem::Directory;
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess, clock::RuntimeClock, local::qualify_private_endpoints,
};
use std::{
    error::Error,
    future::Future,
    io,
    path::{Component, PathBuf},
    sync::Arc,
};

/// Direct local endpoints selected by the owner of an embedded GNUnet node.
/// They must be distinct paths in the same private directory.
#[derive(Debug)]
pub struct LocalEndpoints {
    /// The local CADET client endpoint owned by this service.
    pub cadet: PathBuf,
    /// The node's local peer identity and signing service.
    pub pils: PathBuf,
    /// The node's local CORE upstream for the peer coordinator.
    pub core: PathBuf,
    /// The node's local TRANSPORT upstream for demand hints.
    pub transport: PathBuf,
    /// The node's optional local DHT service for remote path discovery.
    pub dht: Option<PathBuf>,
}

impl LocalEndpoints {
    fn qualify(&self) -> io::Result<Directory> {
        qualify_private_endpoints(
            [&self.cadet, &self.pils, &self.core, &self.transport]
                .map(PathBuf::as_path)
                .into_iter()
                .chain(self.dht.as_deref()),
        )
    }
}

/// Resources for running the peer-enabled foreground on an application's runtime.
pub struct EmbeddedSettings<'a> {
    /// CADET/PILS protocol and capacity settings. Endpoint paths are supplied separately.
    pub config: &'a Configuration,
    /// Original node-selected endpoints, without address discovery or process activation.
    pub endpoints: LocalEndpoints,
    /// Absolute file stem under an application-owned persistent state directory.
    pub monotime_file: PathBuf,
    /// The same source clock as the node's existing services.
    pub clock: Arc<dyn RuntimeClock>,
}

/// The identity verified on both original PILS and CORE connections at startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// The node's Ed25519 peer identity.
    pub peer: [u8; 32],
}

/// Run on the caller's I/O-enabled Tokio runtime and close all original native owners.
/// The node must keep its private directories and dependencies live until this future
/// returns. Complete `stop` to request retirement. The callback runs once after the
/// local listener and peer identity are ready, before application frames are accepted.
/// With no DHT endpoint, CORE neighbors and TRANSPORT hints remain available.
/// Embedded mode performs no process-wide logging, signal registration or STATISTICS IPC.
///
/// # Errors
/// Returns the actual resource, binding, readiness, control or retirement failure.
pub async fn serve_embedded(
    settings: EmbeddedSettings<'_>,
    stop: impl Future<Output = io::Result<()>>,
    on_ready: impl FnOnce(Ready) -> io::Result<()>,
) -> Result<Report, Box<dyn Error>> {
    let EmbeddedSettings {
        config,
        endpoints,
        monotime_file,
        clock,
    } = settings;
    let _directory = endpoints.qualify()?;
    if !monotime_file.is_absolute()
        || monotime_file.file_name().is_none()
        || monotime_file
            .components()
            .any(|part| part == Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CADET requires an absolute persistent monotime file",
        )
        .into());
    }
    let settings = Settings::read_with_monotime(config, Some(monotime_file))?;
    if !settings.peer.enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded CADET requires PEER_CORE",
        )
        .into());
    }
    let mut stop = std::pin::pin!(stop);
    let mut listeners = tokio::select! {
        biased;
        requested = stop.as_mut() => {
            requested?;
            return Ok(Report::default());
        }
        listeners = BoundListeners::bind_local(endpoints.cadet, LocalListenerAccess::Owner) => listeners?,
    };
    let mut on_ready = Some(on_ready);
    let mut notify = |notice| {
        let callback = on_ready
            .take()
            .ok_or_else(|| io::Error::other("CADET readiness already submitted"))?;
        callback(notice)
    };
    let source =
        |path: &std::path::Path| EndpointSource::unix_with_clock(path.to_owned(), clock.clone());
    let pils = source(&endpoints.pils);
    let peers = peer::Endpoints {
        core: source(&endpoints.core),
        dht: endpoints.dht.as_deref().map(source),
        transport: source(&endpoints.transport),
        dh: source(&endpoints.pils),
        signing: source(&endpoints.pils),
    };
    let reports = Reports::default();
    let result = drive::run(
        settings,
        &listeners,
        Inputs {
            pils,
            peers,
            resolver: Resolver::default(),
            statistics: statistics::Owner::disabled(reports.clone()),
            clock,
            control: Control::embedded(stop.as_mut(), &mut notify),
            reports,
        },
    )
    .await
    .and_then(drive::Outcome::finish);
    match listeners.close() {
        Ok(()) => result,
        Err(errors) => {
            let mut failures = Failures::new();
            if let Err(error) = result {
                failures.record(Stage::Application, error);
            }
            for error in errors {
                failures.record(Stage::NativeClose, Box::new(error));
            }
            Err(Box::new(failures))
        }
    }
}
