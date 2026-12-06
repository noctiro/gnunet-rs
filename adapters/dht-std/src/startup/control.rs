//! Lifecycle policy supplied by the owner of the current hosting session.
use super::{Cause, Ready, Settings};
use crate::Report;
use std::{
    fmt,
    future::poll_fn,
    io,
    task::{Context, Poll},
};

pub(super) trait Reports: Copy {
    fn register(self, _: &Context<'_>) {}

    fn failed(self) -> bool {
        false
    }

    fn debug(self, _: &'static str, _: fmt::Arguments<'_>) {}

    fn warning(self, _: &'static str, _: fmt::Arguments<'_>) {}

    fn take_error(self) -> Option<io::Error> {
        None
    }
}

impl Reports for () {}

pub(super) trait Control {
    type Reports: Reports;

    fn reports(&self) -> Self::Reports;

    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>>;

    async fn stopping(&mut self) -> Result<bool, Cause> {
        stopping(self.reports(), |cx| self.poll_stop(cx)).await
    }

    async fn announce(
        &mut self,
        peer: Ready,
        count: usize,
        settings: &Settings,
    ) -> Result<(), Cause>;

    fn poll_resolver(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        Poll::Pending
    }

    fn poll_network(&mut self, _: &mut Context<'_>) -> Result<(), Cause> {
        Ok(())
    }

    fn close_resolver(&mut self) -> Result<(), Cause> {
        Ok(())
    }

    fn stopped(&self, _: &Report) -> io::Result<()> {
        Ok(())
    }
}

pub(super) async fn stopping(
    reports: impl Reports,
    mut poll_stop: impl FnMut(&mut Context<'_>) -> Poll<Result<(), Cause>>,
) -> Result<bool, Cause> {
    poll_fn(|cx| {
        reports.register(cx);
        Poll::Ready(if reports.failed() {
            Ok(true)
        } else {
            match poll_stop(cx) {
                Poll::Ready(result) => result.map(|()| true),
                Poll::Pending => Ok(false),
            }
        })
    })
    .await
}
