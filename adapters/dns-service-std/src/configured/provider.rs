//! OS-launched Apple provider sessions using the ordinary DNS service owners.
use crate::configured::{Failure, foreground, settings::Settings};
use gnunet_apple_dns_proxy::provider::{Controller, Event, StartRequest};
use gnunet_program_host::{
    logging::{Environment, Logger, Stamp},
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_service_runtime::{BoundListeners, activation::Activation};
use std::{future::poll_fn, io, path::Path, task::Poll};

use gnunet_dns_config::configuration::{LOCAL, provider::Provider};
mod runtime;
pub(super) use runtime::{Progress, Runtime};

/// Drive one app-extension controller asynchronously until native retirement.
///
/// The caller supplies the explicit installation paths and original
/// NetworkExtension controller inside an I/O-enabled runtime.
///
/// # Errors
/// Returns the original startup, service or bounded retirement failure.
pub async fn serve_provider(
    controller: Controller,
    resources: &Path,
    binaries: &Path,
) -> Result<(), Failure> {
    serve(controller, resources, binaries, || {
        Ok(foreground::stop::ProviderStop)
    })
    .await
}

/// Drive a macOS system extension with process readiness and a caller-owned stop source.
/// Register that source inside the entered runtime, immediately before starting the service.
///
/// # Errors
/// Returns the original registration, startup, service or bounded retirement failure.
#[cfg(target_os = "macos")]
pub async fn serve_system_provider<F>(
    controller: Controller,
    resources: &Path,
    binaries: &Path,
    register_stop: impl FnOnce() -> io::Result<F>,
) -> Result<(), Failure>
where
    F: FnMut(&mut std::task::Context<'_>) -> Poll<io::Result<()>>,
{
    serve(controller, resources, binaries, || {
        register_stop().map(foreground::stop::SystemStop)
    })
    .await
}

async fn serve<S: foreground::HostStop>(
    mut controller: Controller,
    resources: &Path,
    binaries: &Path,
    register_stop: impl FnOnce() -> io::Result<S>,
) -> Result<(), Failure> {
    loop {
        match poll_fn(|cx| controller.poll_event(cx)).await? {
            Event::Start(start) => {
                return start_service(&mut controller, start, resources, binaries, register_stop)
                    .await;
            }
            Event::Stop(mut stop) => {
                poll_fn(|cx| stop.poll_complete(cx)).await?;
                return Ok(());
            }
            Event::Flow(flow) => drop(flow),
        }
    }
}
async fn start_service<S: foreground::HostStop>(
    controller: &mut Controller,
    start: StartRequest,
    resources: &Path,
    binaries: &Path,
    register_stop: impl FnOnce() -> io::Result<S>,
) -> Result<(), Failure> {
    let (input, flows) = match prepare(start.configuration_file(), resources, binaries).await {
        Ok(prepared) => prepared,
        Err(error) => {
            start.reject();
            // A native stop can race a validation or listener failure before
            // any resource loans are issued. Retain that original obligation.
            if let Poll::Ready(Ok(Event::Stop(mut stop))) =
                poll_fn(|cx| Poll::Ready(controller.poll_event(cx))).await
                && let Err(retirement) = poll_fn(|cx| stop.poll_complete(cx)).await
            {
                return Err(
                    format!("DNS provider startup: {error}; native stop: {retirement}").into(),
                );
            }
            return Err(error);
        }
    };
    let mut native = Runtime::new(controller, start.session(), flows);
    let reports = input.reports.clone();
    let grace = input.settings.grace;
    let outcome = async {
        let stop = register_stop()?;
        foreground::run(
            input,
            async move {
                match start.ready() {
                    Ok(()) => Ok(()),
                    // The retained start callback already received failure. Let
                    // the native event loop drive the original stop to retirement.
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                    Err(error) => Err(error.into()),
                }
            },
            stop,
            Some(&mut native),
        )
        .await
    }
    .await;
    if native.is_closing() {
        return outcome;
    }
    // Host preparation may fail before entering foreground cleanup. No
    // gateway, listeners or statistics owner remain at this point.
    let retirement =
        tokio::time::timeout(grace, poll_fn(|cx| native.poll_cleanup(cx, true, &reports)))
            .await
            .map_err(|error| Box::new(error) as Failure)
            .and_then(|result| result);
    match (outcome, retirement) {
        (outcome, Ok(())) => outcome,
        (Ok(()), Err(error)) => Err(error),
        (Err(original), Err(error)) => {
            Err(format!("DNS provider startup: {original}; native retirement: {error}").into())
        }
    }
}

async fn prepare(
    filename: &Path,
    resources: &Path,
    binaries: &Path,
) -> Result<(foreground::Inputs, runtime::Resources), Failure> {
    let (config, policy) = Provider::load(filename, resources, binaries)?;
    let clock = SharedClock::native(256)?;
    clock.testing_skew(&config)?;
    let mut logger = Logger::new(b"dns", std::process::id(), true)?;
    // NetworkExtension launches the provider without the service logging flags.
    logger.setup_routed(
        b"dns",
        config.get(LOCAL, b"LOGLEVEL"),
        config.get(LOCAL, b"LOGFILE"),
        &Environment::capture(),
        &Stamp::setup_now()?,
        &mut io::stderr(),
    )?;
    let reports = Reporter::new(logger, clock.clone());
    let flows = runtime::Resources::prepare(&policy)?;
    let settings = Settings::from_provider(policy);
    let pending = BoundListeners::prepare_before_identity(&config, b"dns", Activation::default())?;
    let bound = pending.finish_with_access(settings.unix.into()).await?;
    for error in bound.failures() {
        reports.warning(
            "dns.listener.alternate",
            format_args!("dns alternate listener: {error}"),
        );
    }
    crate::configured::startup_check(&reports)?;
    Ok((
        foreground::Inputs {
            config,
            settings,
            bound,
            clock,
            reports,
        },
        flows,
    ))
}
