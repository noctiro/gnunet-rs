//! PROGRAM scope and original native startup ownership.
use super::{Bounds, Facts, Failed, Failure, run};
use crate::options::{Selection, Settings};
use gnunet_program_host::{
    broker::{TaskOutcome, run_resolved},
    program::Prepared,
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_service_startup::{ClientStartup, StopSignals};
use std::{cell::RefCell, rc::Rc};

/// Single explicit PROGRAM work task, using the standard scheduler/Resolver.
pub(crate) async fn scheduled(
    prepared: Prepared,
    clock: SharedClock,
    settings: Settings,
    selection: Selection,
    reporter: Reporter,
    startup: ClientStartup,
) -> Result<(), Failure> {
    let original = Bounds::after(&clock, selection.lifetime)?;
    let signals = StopSignals::for_client(startup.parent)?;
    let facts = Rc::new(RefCell::new(Facts::default()));
    let history = facts.clone();
    let (outcome, cleanup) = run_resolved(
        prepared,
        clock,
        Default::default(),
        "ABD",
        "abd.resolver.activity",
        async move |session| {
            run(
                session, settings, selection, reporter, history, signals, original,
            )
            .await
        },
    )
    .await?;
    let task: Result<(), Failure> = match outcome {
        TaskOutcome::Missing => Err("PROGRAM ended without the original ABD action result".into()),
        TaskOutcome::Rejected { error, shutdown } => Err(Box::new(Failed {
            original: Some(Box::new(error)),
            cleanup: shutdown
                .into_iter()
                .map(|error| Box::new(error) as Failure)
                .collect(),
            facts: facts.clone(),
        })),
        TaskOutcome::Finished {
            result,
            shutdown: None,
        } => result,
        TaskOutcome::Finished {
            result,
            shutdown: Some(error),
        } => Err(Box::new(Failed {
            original: result.err(),
            cleanup: vec![Box::new(error)],
            facts: facts.clone(),
        })),
    };
    match task {
        Ok(()) if cleanup.is_empty() => Ok(()),
        task => Err(Box::new(Failed {
            original: task.err(),
            cleanup,
            facts,
        })),
    }
}
