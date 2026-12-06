mod cooperative;
mod local;

use self::{cooperative::Cooperative, local::Local};
use crate::{Bounds, Error, Limits, Prepared, Progress, Report, types::Mode};
use gnunet_service_runtime::clock::{AbsoluteTime, DeadlineGuard};
use gnunet_types::Error as Fault;
use sha2::{Digest, Sha512};
use std::{
    future::poll_fn,
    mem::size_of,
    task::{Context, Poll},
};

#[cfg(test)]
mod tests;

#[expect(
    clippy::large_enum_variant,
    reason = "Keep local arithmetic inline while allocating cooperative state only for remote work"
)]
enum Operation {
    Local(Local),
    Cooperative(Box<Cooperative>),
}

/// Own one original decryption request, its deadline and any live CONSENSUS source.
/// Dropping a progress observation does not cancel the operation.
pub struct Decrypt {
    operation: Option<Operation>,
    guard: Option<DeadlineGuard>,
    bounds: Bounds,
    start: u64,
    deadline: u64,
    session: [u8; 64],
    report: Option<Report>,
}

impl Decrypt {
    /// Start an admitted request with the dependencies selected for its roster.
    pub fn new(prepared: Prepared, limits: Limits, original: Bounds) -> Result<Self, Error> {
        let Prepared {
            request,
            clock,
            identity,
            mode,
        } = prepared;
        limits.validate()?;
        if request.retained_bytes() > limits.frame_bytes || request.count > limits.peers {
            return Err(Fault::Capacity.into());
        }
        original.check_native()?;
        let expires = request.deadline.min(original.expires());
        if request.start >= expires {
            return Err(Fault::Deadline.into());
        }
        let bounds =
            Bounds::until(clock.as_ref(), AbsoluteTime::from_micros(expires))?.capped_by(original);
        let available = limits
            .retained_bytes
            .checked_sub(Self::FIXED_BYTES)
            .ok_or(Fault::Capacity)?;
        let ciphertext = *request.ciphertext()?;
        let session = Sha512::digest(ciphertext.as_slice()).into();
        let report = Report::new(&request, session, identity);
        let operation = match mode {
            Mode::Local => {
                let transient = request
                    .retained_bytes()
                    .checked_add(Local::TIMER_BYTES)
                    .ok_or(Fault::Overflow)?;
                if transient > available {
                    return Err(Fault::Capacity.into());
                }
                Operation::Local(Local::new(request, &ciphertext, limits.math)?)
            }
            Mode::Cooperative { source, signer } => Operation::Cooperative(Box::new(
                Cooperative::new(request, source, signer, &ciphertext, limits, available)?,
            )),
        };
        let guard = DeadlineGuard::new(clock, bounds)?;
        Ok(Self {
            operation: Some(operation),
            guard: Some(guard),
            bounds,
            start: report.start,
            deadline: report.deadline,
            session,
            report: Some(report),
        })
    }

    const FIXED_BYTES: usize = size_of::<Self>() + size_of::<tokio::time::Sleep>();

    /// Original request start, independent of the clamped owner deadline.
    pub const fn start(&self) -> u64 {
        self.start
    }

    /// Original request deadline, before applying the caller's cap.
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Exact ciphertext-derived session ID; a singleton sends no JOIN.
    pub const fn session_id(&self) -> [u8; 64] {
        self.session
    }

    /// Actual canonical and native bounds, unchanged by source retry.
    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// Conservative reservation for the active owner and its retained allocations.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        let dynamic = match &self.operation {
            Some(Operation::Local(_)) => Local::TIMER_BYTES,
            Some(Operation::Cooperative(owner)) => owner.retained_bytes(),
            None => 0,
        };
        Self::FIXED_BYTES
            .checked_add(dynamic)
            .ok_or_else(|| Fault::Overflow.into())
    }

    /// Observe facts without transferring the report or any private result.
    pub fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }

    fn retire(&mut self) {
        if let Some(Operation::Cooperative(mut owner)) = self.operation.take()
            && let Some(report) = &mut self.report
        {
            owner.close(report);
        }
        self.guard = None;
    }

    /// Cancel, retire the original source and erase any private work or result.
    pub fn close(&mut self) -> Option<Report> {
        if self.operation.is_some()
            && let Some(report) = &mut self.report
        {
            report.cancelled = true;
        }
        self.retire();
        self.report.take()
    }

    /// Transfer final facts after work and the original source have retired.
    pub fn take_report(&mut self) -> Option<Report> {
        if self.operation.is_none() {
            self.report.take()
        } else {
            None
        }
    }

    fn step(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        let guard = self.guard.as_mut().ok_or(Fault::Closed)?;
        std::task::ready!(guard.poll(cx))?;
        let report = self.report.as_mut().ok_or(Fault::Closed)?;
        match self.operation.as_mut().ok_or(Fault::Closed)? {
            Operation::Local(local) => local.poll(cx, guard, report.start),
            Operation::Cooperative(owner) => match owner.step(cx, guard, report)? {
                Some(progress) => {
                    if matches!(progress, Progress::Done(_)) {
                        guard.check()?;
                    }
                    Poll::Ready(Ok(progress))
                }
                None => Poll::Pending,
            },
        }
    }

    /// Drive one bounded step of arithmetic or source I/O.
    pub fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        let result = self.step(cx);
        match &result {
            Poll::Ready(Ok(Progress::Done(outcome))) => {
                if let Some(report) = &mut self.report {
                    report.conclusion = Some(outcome.conclusion());
                }
                self.retire();
            }
            Poll::Ready(Err(_)) => self.retire(),
            _ => {}
        }
        result
    }

    /// Yield before observing another step. Dropping this future preserves the owner.
    pub async fn progress(&mut self) -> Result<Progress, Error> {
        tokio::task::yield_now().await;
        poll_fn(|cx| self.poll_progress(cx)).await
    }
}

impl Drop for Decrypt {
    fn drop(&mut self) {
        self.retire();
    }
}
