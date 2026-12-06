//! Stop, readiness and diagnostics supplied by the enclosing service owner.

use super::Cause;
use crate::{dependencies::diagnostics::OwnedProviderReport, refresh};
use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    task::{Context, Poll},
    time::Duration,
};

/// Diagnostic sink for one service, separate from its mutable run control.
pub trait Reports: Copy {
    /// Wake this reactor when asynchronous reporting fails.
    fn register(self, _: &Context<'_>) {}

    /// Whether reporting failed and further native admissions must stop.
    /// This stays latched after taking the original error.
    fn failed(self) -> bool {
        false
    }

    /// Record normal activity.
    fn debug(self, _: &'static str, _: fmt::Arguments<'_>) {}

    /// Record an observed failure or optional capability loss.
    fn warning(self, _: &'static str, _: fmt::Arguments<'_>) {}

    /// Take the original reporting error during retirement.
    fn take_error(self) -> Option<io::Error> {
        None
    }
}

impl Reports for () {}

/// Enclosing owner's stop observation, startup acknowledgement and reporting.
pub trait Control {
    /// Diagnostic handle independent of mutable run control.
    type Reports: Reports;

    /// Borrow or copy the diagnostic handle.
    fn reports(&self) -> Self::Reports;

    /// Poll the original stop source until it signals or fails.
    /// After a ready result the service no longer polls this method.
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>>;

    /// Poll for a new request to interrupt an already active soft drain.
    /// Controllers with a one-shot stop source can leave this pending.
    fn poll_escalation(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        Poll::Pending
    }

    /// Acknowledge locally initialized IPC once. Any asynchronous wait must
    /// observe stop and reporting failure under the supplied finite bound.
    fn announce(&mut self, budget: Duration) -> impl Future<Output = Result<(), Cause>>;

    /// Observe local retirement after the original Resolver has closed.
    fn stopped(&self, _: Stopped<'_>) -> io::Result<()> {
        Ok(())
    }
}

/// Actual local retirement and dependency observations.
pub struct Stopped<'a> {
    /// All local operations have retired.
    pub local_closed: bool,
    /// Final report from the original dependency provider.
    pub provider: Option<&'a OwnedProviderReport>,
    /// Final report from the original optional refresh owner.
    pub refresh: Option<&'a refresh::Stats>,
}

pub(super) async fn stop_requested(
    reports: impl Reports,
    control: &mut impl Control,
) -> Result<bool, Cause> {
    poll_fn(|cx| {
        reports.register(cx);
        Poll::Ready(if reports.failed() {
            Err(reports
                .take_error()
                .unwrap_or_else(|| io::Error::other("GNS diagnostic sink failed"))
                .into())
        } else {
            match control.poll_stop(cx) {
                Poll::Ready(result) => result.map(|()| true),
                Poll::Pending => Ok(false),
            }
        })
    })
    .await
}
