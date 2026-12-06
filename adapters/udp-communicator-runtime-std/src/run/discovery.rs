//! Correlate the sole application frame with its original native discovery hint.
use crate::{Cause, diagnostics::Diagnostics};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::clock::{BoundsError, RuntimeClock};
use gnunet_transport_application_host::{Application, Bounds, Error, Retired, Step};
use gnunet_udp_communicator_host::{
    communicator::{Communicator, DiscoveryValidation},
    transport,
};
use std::{
    io,
    task::{Context, Poll},
    time::{Duration, Instant},
};

const CONNECT_BUDGET: Duration = Duration::from_secs(60);
const SOURCE_LIFETIME: Duration = Duration::from_secs(86400);
const WRITE_BUDGET: Duration = Duration::from_secs(30);

fn bound_hint(bounds: Bounds, origin: Instant, expires_at: u64) -> Result<Bounds, BoundsError> {
    let native_expiry = origin
        .checked_add(Duration::from_micros(expires_at))
        .ok_or(BoundsError::Overflow)?;
    let bounds = bounds.tightened(bounds.expires(), native_expiry.into());
    bounds.check_native()?;
    Ok(bounds)
}

pub(super) struct Lane {
    source: Application,
    pending: Option<DiscoveryValidation>,
}

impl Lane {
    pub(super) fn new(source: EndpointSource) -> Result<Self, Error> {
        Ok(Self {
            source: Application::new(
                source,
                usize::from(u16::MAX),
                CONNECT_BUDGET,
                SOURCE_LIFETIME,
            )?,
            pending: None,
        })
    }

    pub(super) fn submit(
        &mut self,
        owner: &mut Communicator<'_>,
        clock: &dyn RuntimeClock,
        origin: Instant,
        reporter: &impl Diagnostics,
    ) -> Result<(), Cause> {
        if self
            .pending
            .as_ref()
            .is_some_and(|request| !owner.discovery_validation_current(request))
        {
            self.cancel_pending(reporter)?;
        }
        if self.pending.is_some() || !self.source.idle() || !owner.transport_ready() {
            return Ok(());
        }
        let Some(request) = owner.begin_discovery_validation(super::micros(origin)?)? else {
            return Ok(());
        };
        let bounds = match Bounds::after(clock, WRITE_BUDGET)
            .and_then(|bounds| bound_hint(bounds, origin, request.expires_at()))
        {
            Ok(bounds) => bounds,
            Err(BoundsError::Deadline) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let hint = request.hint();
        let address = transport::address(hint.source);
        match self
            .source
            .validate(hint.peer, address.as_bytes(), hint.network, bounds)
        {
            Ok(()) => {}
            Err(Error::Protocol(gnunet_types::Error::Deadline)) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        self.pending = Some(request);
        Ok(())
    }

    pub(super) fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Step> {
        self.source.poll_native_guard(cx).map(Self::timed_out)
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Step, Error>> {
        match self.source.poll(cx) {
            Poll::Ready(Err(Error::Protocol(gnunet_types::Error::Deadline))) => {
                // A clock sample can cross the native deadline inside poll,
                // even after the caller checked the native guard.
                Poll::Ready(Ok(Self::timed_out(self.source.close())))
            }
            result => result,
        }
    }

    fn timed_out(report: Retired) -> Step {
        Step::Lost {
            report,
            cause: Some(io::ErrorKind::TimedOut.into()),
        }
    }

    pub(super) fn observe(
        &mut self,
        event: Step,
        owner: &mut Communicator<'_>,
        origin: Instant,
        reporter: &impl Diagnostics,
    ) -> Result<(), Cause> {
        match event {
            Step::Written { .. } => {
                let request = self.pending.take().ok_or(gnunet_types::Error::Stale)?;
                // The service may issue CREATE immediately. Apply this local
                // write observation before polling the communicator again.
                owner.complete_discovery_validation(request, super::micros(origin)?);
            }
            Step::Lost { report, cause } => {
                self.pending = None;
                owner.retire_discovery_routes();
                self.restart(report, cause, reporter)?;
            }
            Step::Retry(error) => {
                reporter.warning("udp.application.connect", format_args!("{error}"));
            }
            Step::Activity | Step::Attached(_) => {}
        }
        Ok(())
    }

    /// Retire an incomplete frame before changing the paired local source.
    pub(super) fn cancel_pending(&mut self, reporter: &impl Diagnostics) -> Result<(), Error> {
        if self.pending.take().is_some() {
            let report = self.source.close();
            self.restart(report, Some(io::ErrorKind::Interrupted.into()), reporter)?;
        }
        Ok(())
    }

    fn restart(
        &mut self,
        report: Retired,
        cause: Option<io::Error>,
        reporter: &impl Diagnostics,
    ) -> Result<(), Error> {
        reporter.warning(
            "udp.application.lost",
            format_args!(
                "epoch={} written={} remaining={} cause={cause:?}",
                report.epoch, report.written, report.remaining
            ),
        );
        self.source.restart(CONNECT_BUDGET)
    }

    pub(super) fn close(&mut self) -> Retired {
        self.pending = None;
        self.source.close()
    }
}

#[cfg(test)]
mod tests;
