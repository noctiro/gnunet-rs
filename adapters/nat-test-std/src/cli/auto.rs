//! Autoconfiguration proposals and finite reachability results.
use super::{AutoOptions, Failure, Signals, diagnostic, interval, output};
use crate::{Limits as TestLimits, Outcome, Progress as TestProgress, Test};
use gnunet_client_host::{LiveConfiguration, resolution::SharedResolution};
use gnunet_config::Configuration;
use gnunet_nat_client_host::{self as client, AutoProgress, AutoQuery, Deadlines, Instance};
use gnunet_nat_host::deadline::Bounds;
use gnunet_program_host::reporting::Reporter;
use gnunet_service_runtime::clock::RuntimeClock;
use std::{
    future::{Future, poll_fn},
    path::{Path, PathBuf},
    pin::pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

pub(super) async fn auto(
    config: &Configuration,
    filename: Option<PathBuf>,
    resolution: SharedResolution,
    clock: Arc<dyn RuntimeClock>,
    options: AutoOptions,
    signals: &mut Signals,
    reports: &Reporter,
) -> Result<(), Failure> {
    if !options.configure && options.section.is_none() {
        return Err("select --auto and/or --section".into());
    }
    if options.write && !options.configure {
        return Err("--write requires --auto".into());
    }
    let request = match (options.section.as_deref(), options.protocol) {
        (Some(section), Some(protocol @ (6 | 17))) => Some((section, protocol)),
        (Some(_), _) => return Err("--section test requires exactly --tcp or --udp".into()),
        (None, _) => None,
    };
    let instance = Instance::new();
    let timeout = interval(config, b"TEST_TIMEOUT", 30_000_000)?;
    let proposal = options.configure.then(|| {
        let resolution = resolution.clone();
        let instance = &instance;
        async move {
            let mode = if options.write {
                ProposalMode::Write(filename.as_deref())
            } else {
                ProposalMode::Preview
            };
            autoconfigure(instance, config, mode, resolution, &*clock, timeout).await
        }
    });
    let reachability = request.map(|request| {
        check_reachability(&instance, config, resolution, request, timeout, reports)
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

enum ProposalMode<'a> {
    Preview,
    Write(Option<&'a Path>),
}

async fn autoconfigure(
    instance: &Instance,
    config: &Configuration,
    mode: ProposalMode<'_>,
    resolution: SharedResolution,
    clock: &dyn RuntimeClock,
    timeout: Duration,
) -> Result<(), Failure> {
    let until = Bounds::after(clock, timeout)?.expires();
    let mut query = AutoQuery::from_live(
        instance,
        LiveConfiguration::new(config.duplicate()?),
        resolution,
        Deadlines {
            send_until: until,
            first_input_until: None,
            until,
        },
        Default::default(),
    )?;
    loop {
        match query.drive(None).await? {
            AutoProgress::ResultReady(..) => {
                let result = query
                    .take_result()
                    .ok_or("missing original NAT auto result")?;
                return show_proposal(config, mode, result.response()?);
            }
            AutoProgress::Ended(end) => {
                return Err(format!("original source ended: {:?}", end.cause).into());
            }
            AutoProgress::Closed => return Err("closed without an actual result".into()),
            _ => {}
        }
    }
}

fn show_proposal(
    config: &Configuration,
    mode: ProposalMode<'_>,
    response: client::auto_ipc::Response<'_>,
) -> Result<(), Failure> {
    output(format_args!(
        "NAT auto actual status={} type={}; proposal does not prove connectivity",
        response.status.0, response.nat_type.0
    ))?;
    if response.status != client::auto_ipc::Status::SUCCESS {
        return Err(format!("service returned status {}", response.status.0).into());
    }
    let mut diff = config.fresh()?;
    diff.deserialize(response.configuration_diff, None)?;
    let mut proposed = diff.section_values(b"nat").peekable();
    let mut update = if let ProposalMode::Write(path) = mode
        && proposed.peek().is_some()
    {
        let path = path.ok_or("no selected configuration filename for --write")?;
        Some((config.duplicate()?, path))
    } else {
        None
    };
    for (section, key, value) in proposed {
        if let Some((updated, _)) = &mut update {
            updated.set_value(section, key, Some(value))?;
        }
        output(format_args!(
            "suggested NAT {}={}",
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        ))?;
    }
    if let Some((mut updated, path)) = update {
        updated.set_value(b"ARM", b"CONFIG", None)?;
        let mut defaults = config.fresh()?;
        defaults.load(None)?;
        defaults.write_diffs(&updated, path)?;
        output(format_args!(
            "configuration changes actually written to {}",
            path.display()
        ))?;
    }
    Ok(())
}

async fn check_reachability(
    instance: &Instance,
    config: &Configuration,
    resolution: SharedResolution,
    (section, protocol): (&[u8], u8),
    timeout: Duration,
    reports: &Reporter,
) -> Result<(), Failure> {
    let mut test = Test::from_configuration(
        instance,
        config,
        resolution,
        section,
        protocol,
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
                    Outcome::Received(o) => Ok(output(format_args!(
                        "NAT test received original challenge: target={} transport={:?} address={:?}; unauthenticated network-path observation",
                        o.target(),
                        o.transport(),
                        o.address()
                    ))?),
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
