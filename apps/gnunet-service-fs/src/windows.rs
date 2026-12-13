//! Native Windows bootstrap around the shared FS protocol and worker owners.
use super::{Cause, finish, foreground, settings};
use gnunet_program_host::{
    logging::Logger,
    program::{Environment, PreparationIo},
    reporting::Reporter,
    service::{self, Preparation},
    shared_clock::SharedClock,
};
use gnunet_service_runtime::{Activation, BoundListeners};
use gnunet_service_startup::{ParentRole, ReadyStatus};

pub(super) fn run() -> Result<(), Cause> {
    #[expect(
        unsafe_code,
        reason = "Fresh process captures offered inheritance before logger, filesystem, runtime or competing native owners"
    )]
    // SAFETY: first initialization and sole inheritance capture; failure exits startup.
    let captured = unsafe { gnunet_service_startup::capture_from_environment() }?;
    let clock = SharedClock::native(256)?;
    let mut logger = Logger::new(b"fs", std::process::id(), true)?;
    let selected = match service::prepare(
        b"fs",
        &gnunet_config::ProjectData::default(),
        std::env::args_os(),
        &Environment::capture(),
        PreparationIo::stdio(&mut logger, &clock),
    )? {
        Preparation::Ready(selected) => selected,
        Preparation::Stopped { successful } => {
            return if successful {
                Ok(())
            } else {
                Err("FS SERVICE options failed".into())
            };
        }
    };
    let role = captured.parent_control.as_ref().map(|parent| parent.role());
    if selected.daemonize_requested() && role == Some(ParentRole::Supervisor) {
        #[expect(
            unsafe_code,
            reason = "Exclusive startup owns console and stdio before providers, runtime or stop subscriptions"
        )]
        // SAFETY: output locks have ended; there are no competing cached stdio owners.
        if let Err(error) = unsafe { gnunet_service_startup::daemon::detach_managed() } {
            return finish(Err(Box::new(error)), &Reporter::new(logger, clock));
        }
    }
    let activation = captured
        .activation
        .map(|incoming| Activation::from_imported(incoming.materialize()?))
        .transpose()?
        .unwrap_or_default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if selected.daemonize_requested() && role.is_none() {
        return finish(
            service::detach(&runtime, activation).map_err(|error| error as Cause),
            &Reporter::new(logger, clock),
        );
    }
    let connected = {
        let _entered = runtime.enter();
        captured
            .parent_control
            .map(|parent| parent.register())
            .transpose()?
    };
    let (parent, mut ready) = match connected {
        Some(parent) => (Some(parent.control), Some(parent.ready)),
        None => (None, None),
    };
    let reports = Reporter::new(logger, clock.clone());
    let mut cleanup = gnunet_program_host::broker::ResolverCleanup::default();
    let result = (|| -> Result<(), Cause> {
        if reports.failed() {
            return Ok(());
        }
        let config = service::load_configuration(
            std::sync::Arc::new(gnunet_config::ProjectData::default()),
            selected.configuration(),
        )?;
        clock.testing_skew(&config)?;
        let settings = settings::Settings::read(&config)?;
        gnunet_service_startup::verify_configured_identity(&config, b"fs")?;
        let bound = if activation.is_empty() {
            runtime.block_on(BoundListeners::bind_configured(
                &config,
                b"fs",
                settings.access.into(),
            ))?
        } else {
            let _entered = runtime.enter();
            BoundListeners::from_activation_with_access(activation, settings.access)?
        };
        for error in bound.failures() {
            reports.warning(
                "fs.listener.alternate",
                format_args!("FS alternate listener: {error}"),
            );
        }
        if reports.failed() {
            return Ok(());
        }
        runtime.block_on(foreground::run(
            foreground::Inputs {
                config: &config,
                settings: &settings,
                bound: &bound,
                parent,
                clock: clock.clone(),
                reports: reports.clone(),
                cleanup: &mut cleanup,
            },
            || async {
                if let Some(writer) = &mut ready {
                    writer.signal(ReadyStatus::AcceptRegistered).await?;
                }
                drop(ready.take());
                Ok(())
            },
        ))
    })();
    let result = service::retain_diagnostic(cleanup.finish("FS", result), reports.take_error());
    let result = runtime.block_on(service::finish_startup(result, ready));
    finish(result, &reports)
}
