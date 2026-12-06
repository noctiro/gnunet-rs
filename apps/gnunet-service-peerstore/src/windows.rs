//! Windows identity, activation and parent readiness around the shared service.
use super::{Failure, control::Control, finish, foreground, reporting, settings, storage};
use gnunet_program_host::{
    logging::Logger,
    program::{Environment, PreparationIo},
    reporting::Reporter,
    service::{self, Preparation},
    shared_clock::SharedClock,
};
use gnunet_service_runtime::{Activation, BoundListeners};
use gnunet_service_startup::{ParentRole, ReadyStatus};
use std::io;

pub(super) fn run() -> Result<std::process::ExitCode, Failure> {
    #[expect(
        unsafe_code,
        reason = "Sole fresh-process inheritance capture before competing native owners"
    )]
    // SAFETY: first startup action, before logger, files, runtime or threads.
    let captured = unsafe { gnunet_service_startup::capture_from_environment() }?;
    let clock = SharedClock::native(1024)?;
    let mut logger = Logger::new(b"peerstore", std::process::id(), true)?;
    let selected = match service::prepare(
        b"peerstore",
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
            service::detach(&runtime, activation).map_err(|error| error as Failure),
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
            return Err(io::Error::other("PEERSTORE logger failed before initialization").into());
        }
        let config = settings::configuration(selected.configuration())?;
        clock.testing_skew(&config)?;
        let settings = settings::Settings::read(&config)?;
        gnunet_service_startup::verify_configured_identity(&config, b"peerstore")?;
        let bound = if activation.is_empty() {
            runtime.block_on(BoundListeners::bind_configured(
                &config,
                b"peerstore",
                settings.access.into(),
            ))?
        } else {
            let _entered = runtime.enter();
            BoundListeners::from_activation_with_access(activation, settings.access)?
        };
        for error in bound.failures() {
            reports.warning(
                "peerstore.listener.alternate",
                format_args!("peerstore alternate listener: {error}"),
            );
        }
        let diagnostics = reporting::Reports::new(reports.clone());
        diagnostics.startup_check()?;
        let mut control = {
            let _entered = runtime.enter();
            Control::new(parent)?
        };
        let storage = storage::open(&settings, &clock, &diagnostics)?;
        runtime.block_on(foreground::before_start(&mut control, &diagnostics))?;
        let mut worker = gnunet_peerstore_host::worker::Worker::start(storage, settings.worker)?;
        runtime.block_on(async {
            let result = foreground::run(
                foreground::Inputs {
                    bound: &bound,
                    control,
                    worker: &mut worker,
                    settings: &settings,
                    clock: std::sync::Arc::new(clock.clone()),
                    reports: &diagnostics,
                },
                async {
                    if let Some(writer) = &mut ready {
                        writer.signal(ReadyStatus::AcceptRegistered).await?;
                    }
                    drop(ready.take());
                    Ok(())
                },
            )
            .await;
            let mut cleanup = Vec::new();
            if worker.needs_join() {
                match worker
                    .shutdown(|completion| diagnostics.completion(completion))
                    .await
                {
                    Ok(stopped) => {
                        if let Some(error) = stopped.failure {
                            cleanup.push(Box::new(error) as Failure);
                        }
                    }
                    Err(error) => cleanup.push(Box::new(error) as Failure),
                }
            }
            super::aggregate(result, cleanup)
        })
    })();
    let result = service::retain_diagnostic(result, reports.take_error());
    let result = runtime.block_on(service::finish_startup(result, ready));
    finish(result, &reports)
}
