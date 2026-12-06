//! Autoconfiguration proposals and finite reachability results.
use super::{Execution, Failure, command, diagnostic, interval};
mod options;
mod proposal;
mod status;
use crate::{Limits as TestLimits, Outcome, Progress as TestProgress, Test};
use gnunet_client_host::{LiveConfiguration, resolution::SharedResolution};
use gnunet_config::Configuration;
use gnunet_nat_client_host::{
    self as client, AutoProgress, AutoQuery, AutoResult, Deadlines, Instance,
};
use gnunet_program_host::{locale::Translations, reporting::Reporter};
use gnunet_service_runtime::clock::{Bounds, BoundsError};
use options::{AutoOptions, PortTest, ProposalMode};
use std::{
    future::{Future, poll_fn},
    io::{self, Write},
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};

fn write_success(catalog: &dyn Translations, out: &mut impl Write) -> io::Result<()> {
    let result = status::text(catalog, client::auto_ipc::Status::SUCCESS)?;
    out.write_all(b"NAT test result: ")?;
    out.write_all(&result)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Run the installed NAT autoconfiguration and reachability command.
///
/// # Errors
/// Returns an error if PROGRAM cannot prepare the invocation.
pub fn run(
    startup: gnunet_service_startup::ClientStartup,
) -> Result<std::process::ExitCode, Failure> {
    command::run::<options::Flags>(startup)
}

async fn auto(options: AutoOptions, ctx: Execution<'_>) -> Result<(), Failure> {
    let Execution {
        config,
        resolution,
        signals,
        reports,
    } = ctx;
    let (proposal, test) = match options {
        AutoOptions::Proposal(proposal) => (Some(proposal), None),
        AutoOptions::Test(test) => (None, Some(Ok(test))),
        AutoOptions::Both(proposal, test) => (Some(proposal), Some(test)),
    };
    let instance = Instance::new();
    let timeout = interval(config, b"TEST_TIMEOUT", 30_000_000)?;
    let proposal = proposal.map(|mode| {
        autoconfigure(
            &instance,
            config,
            mode,
            resolution.clone(),
            timeout,
            reports,
        )
    });
    let reachability = test.map(|test| async {
        let test = test?;
        check_reachability(&instance, config, resolution, test, timeout, reports).await
    });
    drive_actions(proposal, reachability, |cx| {
        signals.poll_stop(cx).map_err(Into::into)
    })
    .await
}

/// Each future owns its original IPC and test resources. A terminal result
/// retires only its own future; a stop drops the remaining owners.
async fn drive_actions(
    proposal: Option<impl Future<Output = Result<(), Failure>>>,
    reachability: Option<impl Future<Output = Result<(), Failure>>>,
    mut poll_stop: impl FnMut(&mut Context<'_>) -> Poll<Result<(), Failure>>,
) -> Result<(), Failure> {
    let mut proposal = pin!(proposal);
    let mut reachability = pin!(reachability);
    let mut failures = ActionFailures::default();
    failures.stop = poll_fn(|cx| {
        if let Poll::Ready(stop) = poll_stop(cx) {
            return Poll::Ready(stop);
        }
        if let Some(action) = proposal.as_mut().as_pin_mut()
            && let Poll::Ready(result) = action.poll(cx)
        {
            failures.proposal = result.err();
            proposal.set(None);
        }
        if let Some(action) = reachability.as_mut().as_pin_mut()
            && let Poll::Ready(result) = action.poll(cx)
        {
            failures.reachability = result.err();
            reachability.set(None);
        }
        if proposal.as_ref().get_ref().is_none() && reachability.as_ref().get_ref().is_none() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
    .err();
    failures.finish()
}

#[derive(Debug, Default)]
struct ActionFailures {
    proposal: Option<Failure>,
    reachability: Option<Failure>,
    stop: Option<Failure>,
}

impl ActionFailures {
    fn finish(self) -> Result<(), Failure> {
        if self.proposal.is_none() && self.reachability.is_none() && self.stop.is_none() {
            Ok(())
        } else {
            Err(Box::new(self))
        }
    }
}

impl std::fmt::Display for ActionFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NAT actions:")?;
        for (label, error) in [
            ("autoconfiguration", self.proposal.as_deref()),
            ("reachability test", self.reachability.as_deref()),
            ("stop", self.stop.as_deref()),
        ] {
            if let Some(error) = error {
                write!(f, " {label}=({error})")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for ActionFailures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.proposal
            .as_deref()
            .or(self.reachability.as_deref())
            .or(self.stop.as_deref())
    }
}

async fn autoconfigure(
    instance: &Instance,
    config: &Configuration,
    mode: ProposalMode,
    resolution: SharedResolution,
    timeout: Duration,
    reports: &Reporter,
) -> Result<(), Failure> {
    let bounds = Bounds::after(&*resolution.clock(), timeout)?;
    let query = AutoQuery::from_live(
        instance,
        LiveConfiguration::new(config.duplicate()?),
        resolution,
        Deadlines {
            send_until: bounds.expires(),
            first_input_until: None,
            until: bounds.expires(),
        },
        Default::default(),
    )?;
    let result = receive_proposal(query, bounds).await?;
    proposal::show(
        config,
        mode,
        result.response()?,
        reports,
        &mut io::stdout().lock(),
    )
}

async fn receive_proposal<'id>(
    mut query: AutoQuery<'id>,
    bounds: Bounds,
) -> Result<AutoResult<'id>, Failure> {
    // The timeout starts before copying and serializing the configuration.
    bounds.check_native()?;
    loop {
        match query.drive(Some(bounds.hard())).await? {
            AutoProgress::ResultReady(..) => {
                bounds.check(&*query.clock())?;
                return query
                    .take_result()
                    .ok_or_else(|| "missing original NAT auto result".into());
            }
            AutoProgress::WaitDeadline => return Err(BoundsError::Deadline.into()),
            AutoProgress::Ended(end) => {
                return Err(format!("original source ended: {:?}", end.cause).into());
            }
            AutoProgress::Closed => return Err("closed without an actual result".into()),
            _ => {}
        }
    }
}

async fn check_reachability(
    instance: &Instance,
    config: &Configuration,
    resolution: SharedResolution,
    test: PortTest,
    timeout: Duration,
    reports: &Reporter,
) -> Result<(), Failure> {
    let mut test = Test::from_configuration(
        instance,
        config,
        resolution,
        &test.section,
        test.protocol,
        timeout,
        TestLimits::default(),
    )
    .await?;
    loop {
        match test.drive(None).await? {
            TestProgress::Ended(end) => {
                if let Some(original) = &end.registration {
                    diagnostic(
                        reports,
                        format_args!("NAT test original registration end: {:?}", original.source),
                    );
                }
                return match end.outcome {
                    Outcome::Received(o) => {
                        reports.debug(
                            "nat.auto.test.challenge",
                            format_args!(
                                "NAT test received original challenge: target={} transport={:?} address={:?}; unauthenticated network-path observation",
                                o.target(),
                                o.transport(),
                                o.address()
                            ),
                        );
                        write_success(reports.translations()?.as_ref(), &mut io::stdout().lock())?;
                        Ok(())
                    }
                    Outcome::Timeout => Err("original deadline elapsed".into()),
                    Outcome::Cancelled => Err("test cancelled".into()),
                    Outcome::Failed(error) => Err(error),
                };
            }
            TestProgress::Closed => return Err("closed without an original terminal result".into()),
            TestProgress::TargetFailed { target, error } => {
                diagnostic(
                    reports,
                    format_args!("NAT test target {target} failed: {error}"),
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
