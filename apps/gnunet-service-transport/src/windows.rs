//! Windows identity, activation and parent readiness around the shared service.
use super::{Failure, configuration, finish, reporting};
use gnunet_program_host::{
    logging::Logger,
    program::{Environment, PreparationIo},
    reporting::Reporter,
    service::{self, Preparation},
    shared_clock::SharedClock,
};
use gnunet_service_runtime::{Activation, BoundListeners};
use gnunet_service_startup::StopSignals;
use gnunet_service_startup::{ParentRole, ReadyStatus};
use gnunet_transport_service_host::{foreground, generation::Reservations, settings::Settings};
use std::io;

pub(super) fn run() -> Result<std::process::ExitCode, Failure> {
    #[expect(
        unsafe_code,
        reason = "Sole fresh-process inheritance capture before competing native owners"
    )]
    // SAFETY: first startup action, before logger, files, runtime or threads.
    let captured = unsafe { gnunet_service_startup::capture_from_environment() }?;
    let clock = SharedClock::native(256)?;
    let mut logger = Logger::new(b"transport", std::process::id(), true)?;
    let selected = match service::prepare(
        b"transport",
        &gnunet_config::ProjectData::default(),
        std::env::args_os(),
        &Environment::capture(),
        PreparationIo::stdio(&mut logger, &clock),
    )? {
        Preparation::Ready(selected) => selected,
        Preparation::Stopped { successful } => {
            return Ok(if successful {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            });
        }
    };
    let role = captured.parent_control.as_ref().map(|parent| parent.role());
    if selected.daemonize_requested() && role == Some(ParentRole::Supervisor) {
        #[expect(
            unsafe_code,
            reason = "Exclusive startup owns console and stdio before runtime and stop subscriptions"
        )]
        // SAFETY: option output locks ended; no providers or cached stdio owners exist.
        if let Err(error) = unsafe { gnunet_service_startup::daemon::detach_managed() } {
            return finish(Err(error.into()), &Reporter::new(logger, clock));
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
            gnunet_windows_service_supervisor::detach(&runtime, activation)
                .map_err(|error| error as Failure),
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
    let result = (|| -> Result<(), Failure> {
        if reports.failed() {
            return Err(io::Error::other("TRANSPORT logger failed before initialization").into());
        }
        let config = configuration(selected.configuration())?;
        clock.testing_skew(&config)?;
        let settings = Settings::read(&config)?;
        gnunet_service_startup::verify_configured_identity(&config, b"transport")?;
        let bound = if activation.is_empty() {
            runtime.block_on(BoundListeners::bind_configured(
                &config,
                b"transport",
                settings.unix.into(),
            ))?
        } else {
            let _entered = runtime.enter();
            BoundListeners::from_activation_with_access(activation, settings.unix)?
        };
        for error in bound.failures() {
            reports.warning(
                "transport.listener.alternate",
                format_args!("transport alternate listener: {error}"),
            );
        }
        let stop = {
            let _entered = runtime.enter();
            StopSignals::new(parent)?
        };
        let observations = reporting::notices(reports.clone(), || Ok(()));
        let notification = if ready.is_some() {
            Some(foreground::Readiness::new(async {
                if let Some(writer) = ready.as_mut() {
                    writer.signal(ReadyStatus::AcceptRegistered).await?;
                }
                drop(ready.take());
                Ok(())
            }))
        } else {
            None
        };
        gnunet_service_runtime::private_parents(&settings.stamp_path)?;
        gnunet_service_runtime::private_parents(&settings.dv.store)?;
        let generation = Reservations::open(&settings.stamp_path)?;
        runtime.block_on(foreground::service(
            config,
            clock.clone(),
            settings,
            foreground::Listening {
                bound,
                stop,
                readiness: notification,
            },
            generation,
            observations,
        ))
    })();
    let result = service::retain_diagnostic(result, reports.take_error());
    let result = runtime.block_on(service::finish_startup(result, ready));
    finish(result, &reports)
}
