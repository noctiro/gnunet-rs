//! Foreground official configuration, listener activation and shared CLIENT process ports.
use crate::{
    Limits,
    statistics::{NoStatistics, StatisticsFactory},
};
use gnunet_config::{Configuration, ProjectData};
use gnunet_nse::{crypto::WorkBits, owner};
use gnunet_service_runtime::{
    Activation, BoundListeners,
    accepted::SocketEvent,
    clock::{RuntimeClock, SystemClock},
    credentials::UnixAccess,
};
mod driver;
mod embedded;
mod identity;
mod reporting;
pub use crate::histogram::{
    Failure as HistogramFailure, IoFailure as HistogramIoFailure, Report as HistogramReport,
};
use driver::{Foreground, Sources, run_foreground};
pub use embedded::{EmbeddedSettings, LocalEndpoints, Ready, serve_embedded};
#[cfg(unix)]
use gnunet_service_runtime::ListenerPreparation;
#[cfg(unix)]
pub use identity::ConfiguredIdentityMismatch;
pub use identity::verify_configured_identity;
use reporting::DefaultDiagnostics;
pub use reporting::{AdmissionDiagnostics, AdmissionFailure, Report};
use std::{error::Error, future::Future, io, path::Path, sync::Arc};

/// Lifecycle hooks driven by the same foreground NSE run.
pub struct ForegroundHooks<R, S, O, D> {
    /// Observe an activated peer after its original sources agree.
    pub ready: R,
    /// Request retirement of the original foreground run.
    pub shutdown: S,
    /// Observe native subscriber socket events during the run.
    pub observe_socket: O,
    /// Report subscriber admission failures and monitor diagnostic failure.
    pub diagnostics: D,
}

/// Load official installation defaults followed by the selected/default user file.
pub fn configuration(selected: Option<&Path>) -> Result<Configuration, Box<dyn Error>> {
    let project = Arc::new(ProjectData::default());
    let mut cfg = Configuration::create(project.clone(), Default::default())?;
    let discovered = gnunet_config::default_filename(&project)?;
    let selected = selected
        .map(Path::to_path_buf)
        .or_else(|| discovered.filter(|p| p.is_file()));
    cfg.load(selected.as_deref())?;
    Ok(cfg)
}
/// Read exact official NSE INTERVAL, WORKDELAY and WORKBITS values. Installation
/// defaults select1h/5ms/15; missing or invalid required settings are errors.
pub fn settings(config: &Configuration) -> Result<owner::Config, Box<dyn Error>> {
    Ok(owner::Config {
        interval_micros: config.get_time(b"NSE", b"INTERVAL")?,
        work_delay_micros: config.get_time(b"NSE", b"WORKDELAY")?,
        work_bits: WorkBits::new(u16::try_from(config.get_number(b"NSE", b"WORKBITS")?)?)?,
        ..owner::Config::default()
    })
}
// Configured foreground ownership chooses once, before listener/proof/native
// client admission. Direct Host constructors retain their explicit Limits.
fn configured_limits(config: &Configuration, mut limits: Limits) -> Result<Limits, Box<dyn Error>> {
    limits.pils_profile = gnunet_pils::Profile::configured(config.get(b"PILS", b"PROFILE"), None)?;
    Ok(limits)
}
/// Read both exact official Unix credential options. The shared UnixAccess
/// implementation applies UID priority; parsing never silently removes a bad
/// configured restriction.
pub fn unix_access(config: &Configuration) -> Result<UnixAccess, gnunet_config::Error> {
    let read = |key: &[u8]| {
        config
            .get_optional_yesno(b"NSE", key)
            .map(|v| v.unwrap_or(false))
    };
    Ok(UnixAccess {
        match_uid: read(b"UNIX_MATCH_UID")?,
        match_gid: read(b"UNIX_MATCH_GID")?,
    })
}
/// Run the actual foreground native NSE service on a shared absolute UTC source.
/// No C service, hidden Resolver task or native DNS replacement is created.
pub async fn foreground(
    config: &Configuration,
    activation: Activation,
    limits: Limits,
    ready: impl FnMut(&BoundListeners, [u8; 32]) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    foreground_with_clock(
        config,
        activation,
        limits,
        ready,
        shutdown,
        observe,
        Arc::new(SystemClock),
    )
    .await
}
/// Compose actual CORE/PILS clients and one explicitly driven process Resolver on
/// the caller's canonical absolute UTC clock. The host owns all original effects.
pub async fn foreground_with_clock(
    config: &Configuration,
    activation: Activation,
    limits: Limits,
    ready: impl FnMut(&BoundListeners, [u8; 32]) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(SocketEvent),
    clock: Arc<dyn RuntimeClock>,
) -> Result<Report, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let limits = configured_limits(config, limits)?;
    #[cfg(unix)]
    let bound = BoundListeners::bind(config, b"NSE", activation).await?;
    #[cfg(windows)]
    let bound = {
        let access = unix_access(config)?;
        if activation.is_empty() {
            BoundListeners::bind_configured(config, b"NSE", access.into()).await?
        } else {
            BoundListeners::from_activation_with_access(activation, access)?
        }
    };
    run_foreground(
        Foreground {
            config,
            bound: &bound,
            limits,
            clock,
            sources: Sources::Configured,
        },
        ForegroundHooks {
            ready,
            shutdown,
            observe_socket: observe,
            diagnostics: DefaultDiagnostics::Stderr,
        },
        NoStatistics,
        Some(std::future::ready(Ok(()))),
    )
    .await
}

/// Run with original inherited/prebound TCP listeners prepared before an
/// explicit new-process identity transition. The caller applies USERNAME
/// synchronously; this async entry only verifies the actual selected IDs and
/// finishes the deferred new Unix bind under that identity. It never calls
/// setuid, reopens an inherited/TCP socket or constructs a privilege report.
/// The same entered runtime must own the preparation and this service future.
#[cfg(unix)]
pub async fn foreground_prepared(
    config: &Configuration,
    listeners: ListenerPreparation,
    limits: Limits,
    ready: impl FnMut(&BoundListeners, [u8; 32]) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    foreground_prepared_with_clock(
        config,
        listeners,
        limits,
        ForegroundHooks {
            ready,
            shutdown,
            observe_socket: observe,
            diagnostics: DefaultDiagnostics::Stderr,
        },
        Arc::new(SystemClock),
        NoStatistics,
    )
    .await
}

/// Prepared-listener service on the caller's canonical absolute clock. Refusal
/// closes the still-unadmitted original listeners. Actual identity verification
/// and Unix finish precede proof storage and all CORE/PILS/Host work. This keeps
/// native proof/close/first-error behavior in the same shared driver as ordinary
/// [`foreground_with_clock`], without a background task or identity mutation.
#[cfg(unix)]
pub async fn foreground_prepared_with_clock<F: StatisticsFactory>(
    config: &Configuration,
    listeners: ListenerPreparation,
    limits: Limits,
    hooks: ForegroundHooks<
        impl FnMut(&BoundListeners, [u8; 32]) -> io::Result<()>,
        impl Future<Output = io::Result<()>>,
        impl FnMut(SocketEvent),
        impl AdmissionDiagnostics,
    >,
    clock: Arc<dyn RuntimeClock>,
    statistics_factory: F,
) -> Result<Report<F::Report>, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let limits = configured_limits(config, limits)?;
    let bound = listeners.finish().await?;
    run_foreground(
        Foreground {
            config,
            bound: &bound,
            limits,
            clock,
            sources: Sources::Configured,
        },
        hooks,
        statistics_factory,
        Some(std::future::ready(Ok(()))),
    )
    .await
}

/// Drive caller-owned completed listeners and the actual CORE/PILS/proof owners.
/// The notification is polled once, only after real activation and the synchronous
/// ready observer. Its fixed native deadline observes the same shutdown and
/// diagnostic latch; failure still closes original hosts, statistics and Resolver.
pub async fn foreground_listening_with_clock<F: StatisticsFactory>(
    config: &Configuration,
    bound: BoundListeners,
    limits: Limits,
    hooks: ForegroundHooks<
        impl FnMut(&BoundListeners, [u8; 32]) -> io::Result<()>,
        impl Future<Output = io::Result<()>>,
        impl FnMut(SocketEvent),
        impl AdmissionDiagnostics,
    >,
    notification: impl Future<Output = Result<(), Box<dyn Error>>>,
    clock: Arc<dyn RuntimeClock>,
    statistics_factory: F,
) -> Result<Report<F::Report>, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let limits = configured_limits(config, limits)?;
    run_foreground(
        Foreground {
            config,
            bound: &bound,
            limits,
            clock,
            sources: Sources::Configured,
        },
        hooks,
        statistics_factory,
        Some(notification),
    )
    .await
}

#[cfg(test)]
mod tests;
