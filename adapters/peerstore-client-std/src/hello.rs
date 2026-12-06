//! Actual official HELLO-add composition over one exclusively borrowed idle
//! general Client. Scan/STOP/REPLACE and results remain on their original MQ.
use crate::{
    Cancel, Client, Command, Epoch, Error, Filter, Operation, Outcome, Progress, Reason, Record,
    Submission,
};
use gnunet_hello::{
    AbsoluteTime, Hello, Limits as HelloLimits, SignatureCoverage, SignatureProfile,
};
use gnunet_service_runtime::{
    clock::Bounds,
    framing::{FrameInput, OwnedFrame},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::{
    future::{Future, poll_fn},
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;
/// Explicit original caller policies. Crypto is only the admitted public HELLO
/// signature verifier; this helper never accesses or derives a private key.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Explicit original public producer's signature-coverage profile.
    pub profile: SignatureProfile,
    /// Shared bounded canonical public address parser/storage limits.
    pub hello: HelloLimits,
    /// Actual caller UTC observation for incoming HELLO expiry verification.
    pub now: AbsoluteTime,
    /// Optional caller deadline in both clock domains. The HELLO's signed expiry still applies.
    pub bounds: Option<Bounds>,
    /// Fixed original STOP/cancellation suffix-drain allowance.
    pub grace: Duration,
}
/// Real terminal result; ExistingNewer is an observation, not a new write ACK.
#[derive(Clone, Copy, Debug)]
pub enum AddOutcome {
    /// Original authoritative STORE_RESULT,1 means GNUNET_OK.
    StoreResult(i32),
    /// A newer signature-checked HELLO was observed; no STORE was admitted.
    ExistingNewer {
        /// Actual original scan retirement, including STOP's lack of ACK.
        scan: Outcome,
    },
    /// Scan failed/expired or original caller cancellation interrupted work.
    Interrupted {
        /// Original local reason, if this helper initiated cancellation.
        reason: Option<Fault>,
        /// Exact original wire/local operation outcome, never recast as saved.
        actual: Outcome,
    },
}
/// Original entire add operation, preserving its exact scan/store/source tokens.
#[derive(Clone, Copy, Debug)]
pub struct Completion<'id> {
    /// Incoming public peer, taken only from verified HELLO metadata.
    pub peer: [u8; 32],
    /// Actual signature coverage; default addresses are not authenticated.
    pub coverage: SignatureCoverage,
    /// Original actual scan operation.
    pub scan: Operation<'id>,
    /// Original actual REPLACE admission, absent when never submitted.
    pub store: Option<Operation<'id>>,
    /// Original observed actual physical source, never a raw RID.
    pub epoch: Option<Epoch<'id>>,
    /// Authoritative/local result.
    pub outcome: AddOutcome,
}
/// Caller-visible real progress. Native observations are not swallowed; a
/// Finished result comes only after matching original provider retirement.
pub enum AddProgress<'id> {
    /// An original unchanged actual client observation.
    Native(Progress<'id>),
    /// Original scan credit or REPLACE was actually admitted locally, not saved.
    Admitted,
    /// Actual terminal correlation, emitted once.
    Finished(Completion<'id>),
    /// Caller wait ended; the original operation remains live.
    WaitDeadline,
    /// Original result already emitted; no new IO is started.
    Closed,
}
#[derive(Clone, Copy)]
enum Stage<'id> {
    Scan(Operation<'id>),
    ReadyStore,
    Store(Operation<'id>),
    Stopping {
        operation: Operation<'id>,
        until: Instant,
        cancel: Option<Cancel>,
    },
    Done,
}
/// One reusable public add owner. Start requires Client.is_idle() and holds
/// its exclusive borrow, so close/drop cannot silently cancel another operation.
/// Normal completion releases only this operation; caller can reuse its Client.
/// Cancellation/error can physically close that original MQ; no payload replays.
pub struct HelloAdd<'borrow, 'id> {
    client: &'borrow mut Client<'id>,
    scratch: &'borrow mut [u8],
    frame: Option<OwnedFrame>,
    peer: [u8; 32],
    expiry: u64,
    coverage: SignatureCoverage,
    profile: SignatureProfile,
    limits: HelloLimits,
    expires: Option<u64>,
    hard: Option<Instant>,
    grace: Duration,
    scan: Operation<'id>,
    store: Option<Operation<'id>>,
    epoch: Option<Epoch<'id>>,
    stage: Stage<'id>,
    grant: bool,
    newer: bool,
    reason: Option<Fault>,
    finished: Option<Completion<'id>>,
}
fn temporary(error: &Error) -> bool {
    matches!(
        error,
        Error::Protocol(Fault::Capacity | Fault::WouldBlock | Fault::NotReady)
    )
}
impl<'borrow, 'id> HelloAdd<'borrow, 'id> {
    /// Copy the validated HELLO and begin an exact-peer cache iteration.
    /// The signed expiry caps the original operation deadline.
    ///
    /// # Errors
    /// Refuses invalid input or failure to admit the original iteration.
    pub fn start(
        client: &'borrow mut Client<'id>,
        frame: &[u8],
        scratch: &'borrow mut [u8],
        options: Options,
    ) -> Result<Self, Error> {
        Self::start_input(client, frame.into(), scratch, options)
    }

    /// Start the same add operation by transferring the original HELLO allocation.
    /// Oversized backing is compacted to the configured input limit.
    ///
    /// # Errors
    /// Refuses invalid input or failure to admit the original iteration.
    /// The frame is consumed on refusal as well as successful admission.
    pub fn start_owned(
        client: &'borrow mut Client<'id>,
        frame: OwnedFrame,
        scratch: &'borrow mut [u8],
        options: Options,
    ) -> Result<Self, Error> {
        let mut buffer = frame.into_buffer();
        Self::start_input(client, buffer.input(), scratch, options)
    }

    fn start_input(
        client: &'borrow mut Client<'id>,
        mut frame: FrameInput<'_>,
        scratch: &'borrow mut [u8],
        options: Options,
    ) -> Result<Self, Error> {
        if !client.is_idle() {
            return Err(Fault::Conflict.into());
        }
        let started = Instant::now();
        let hard = options.bounds.map(Bounds::hard);
        if options
            .bounds
            .is_some_and(|b| b.expires() <= options.now.as_micros() || b.hard() <= started)
            || options.grace.is_zero()
            || hard.unwrap_or(started).checked_add(options.grace).is_none()
            || scratch.len() < options.hello.maximum_address_bytes
        {
            return Err(Fault::InvalidInput.into());
        }
        let hello = Hello::parse_message(frame.bytes(), None, scratch, options.hello)?;
        let checked = hello.verify_at(options.profile, options.now)?;
        let peer = *hello.peer().as_bytes();
        let expiry = hello.expiration().as_micros();
        let coverage = checked.coverage();
        let expires = match (
            options.bounds.map(Bounds::expires),
            hello.expiration().is_never(),
        ) {
            (caller, true) => caller,
            (caller, false) => Some(caller.map_or(expiry, |at| at.min(expiry))),
        };
        // Preflight official complete STORE width before even scanning.
        crate::ipc::Request::Store(crate::ipc::Envelope {
            rid: 0,
            options: 1,
            reserved: 0,
            record: Record {
                peer,
                expiry,
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
                value: frame.bytes(),
            },
        })
        .encoded_len()?;
        let frame = frame.try_retain(options.hello.maximum_input_bytes)?;
        let epoch = client.epoch();
        let scan = client.iterate(
            Filter {
                peer: Some(peer),
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
            },
            expires,
        )?;
        Ok(Self {
            client,
            scratch,
            frame: Some(frame),
            peer,
            expiry,
            coverage,
            profile: options.profile,
            limits: options.hello,
            expires,
            hard,
            grace: options.grace,
            scan,
            store: None,
            epoch,
            stage: Stage::Scan(scan),
            grant: false,
            newer: false,
            reason: None,
            finished: None,
        })
    }
    /// Original scan capability, useful for diagnostics only.
    pub const fn scan(&self) -> Operation<'id> {
        self.scan
    }
    /// Take the already correlated terminal fact without polling a clock/IO.
    /// This is the same once-only result returned by AddProgress::Finished.
    pub fn take_completion(&mut self) -> Option<Completion<'id>> {
        self.finished.take()
    }
    fn operation(&self) -> Option<Operation<'id>> {
        match self.stage {
            Stage::Scan(op) | Stage::Store(op) | Stage::Stopping { operation: op, .. } => Some(op),
            Stage::ReadyStore | Stage::Done => None,
        }
    }
    fn finish(&mut self, outcome: AddOutcome) {
        self.stage = Stage::Done;
        self.finished = Some(Completion {
            peer: self.peer,
            coverage: self.coverage,
            scan: self.scan,
            store: self.store,
            epoch: self.epoch,
            outcome,
        });
    }
    fn original_epoch(&mut self, epoch: Epoch<'id>) -> Result<(), Error> {
        if self.epoch.is_some_and(|old| old != epoch) {
            return Err(Fault::StaleGeneration.into());
        }
        self.epoch = Some(epoch);
        Ok(())
    }
    fn stop_for(&mut self, reason: Option<Fault>) -> Result<Option<Cancel>, Error> {
        if matches!(self.stage, Stage::Done) {
            return Err(Fault::Closed.into());
        }
        if let Stage::Stopping { cancel, .. } = self.stage {
            if cancel.is_some() {
                self.reason = self.reason.or(reason);
            }
            return Ok(cancel);
        }
        if let Some(op) = self.operation() {
            let now = Instant::now();
            let until = self
                .hard
                .map_or(now, |at| at.min(now))
                .checked_add(self.grace)
                .ok_or(Fault::Overflow)?;
            // A loss or clock expiry may have retired the operation and queued
            // its true terminal outcome between two caller-driven steps.
            let cancel = if self.client.live(op) {
                self.reason = reason;
                Some(self.client.cancel(op)?)
            } else {
                None
            };
            self.stage = Stage::Stopping {
                operation: op,
                until,
                cancel,
            };
            Ok(cancel)
        } else {
            self.finish(AddOutcome::Interrupted {
                reason,
                actual: Outcome::Local {
                    reason: Reason::Cancelled,
                    submission: Submission::Unsent,
                },
            });
            Ok(Some(Cancel::Unsent))
        }
    }
    /// Cancel only this original intent. STOP/suffix debt remains on that MQ;
    /// poll to its original fixed grace or close the physical source explicitly.
    /// Returns `None` if the client had already retired the operation. Its
    /// terminal outcome remains available through `drive`.
    pub fn cancel(&mut self) -> Result<Option<Cancel>, Error> {
        match self.stop_for(Some(Fault::Cancelled)) {
            Ok(cancel) => Ok(cancel),
            Err(error) => Err(self.failure(error)),
        }
    }
    /// Native deadline of the current STOP or STORE retirement. Repeated
    /// cancellation and observation cannot extend this target.
    #[must_use]
    pub const fn retirement_deadline(&self) -> Option<Instant> {
        match self.stage {
            Stage::Stopping { until, .. } => Some(until),
            _ => None,
        }
    }
    /// Actual immediate physical close, requiring no clock sample. Native/local
    /// terminal observations remain available in the original Client event queue.
    pub fn close(&mut self) -> Result<Option<Progress<'id>>, Error> {
        if matches!(self.stage, Stage::Done) {
            return Ok(None);
        }
        self.stage = Stage::Done;
        self.client.close()
    }
    fn failure(&mut self, original: Error) -> Error {
        match self.close() {
            Ok(_) => original,
            Err(cleanup) => Error::Io(std::io::Error::other(format!(
                "HELLO-add original={original}; independent original MQ close={cleanup}"
            ))),
        }
    }
    fn native(&mut self, event: &Progress<'id>) -> Result<(), Error> {
        match event {
            Progress::Connected(epoch) => self.original_epoch(*epoch)?,
            Progress::Written {
                epoch,
                operation,
                command,
                ..
            } => {
                if *operation != self.scan && Some(*operation) != self.store {
                    return Err(Fault::StaleGeneration.into());
                }
                self.original_epoch(*epoch)?;
                if matches!(command, Command::Stop) {
                    self.grant = false;
                }
            }
            Progress::Record(observation) => {
                if !matches!(self.stage,Stage::Scan(op)if op==observation.operation()) {
                    return Err(Fault::StaleGeneration.into());
                }
                self.original_epoch(observation.epoch())?;
                let row = observation.record()?.record;
                if row.peer != self.peer
                    || row.subsystem != Some(HELLO_SUBSYSTEM)
                    || row.key != Some(HELLO_KEY)
                {
                    return Err(Fault::Malformed.into());
                }
                // Unknown/resource-refused cached data cannot authorize replacing
                // a possibly newer original record. Fail without any STORE.
                let cached = Hello::parse_message(row.value, None, self.scratch, self.limits)?;
                cached.verify_signature(self.profile)?;
                if cached.peer().as_bytes() != &self.peer {
                    return Err(Fault::Authentication.into());
                }
                let newer = cached.expiration().as_micros() > self.expiry;
                if newer {
                    self.newer = true;
                    self.frame = None;
                    self.stop_for(None)?;
                } else {
                    self.grant = true;
                }
            }
            Progress::Completed {
                epoch,
                operation,
                outcome,
                ..
            } => {
                if Some(*operation) != self.operation() {
                    return Err(Fault::StaleGeneration.into());
                }
                if let Some(epoch) = epoch {
                    self.original_epoch(*epoch)?;
                }
                match (self.stage, *outcome) {
                    (Stage::Scan(_), Outcome::IterationEnd(1)) if self.reason.is_none() => {
                        self.stage = Stage::ReadyStore;
                        self.grant = false;
                    }
                    (Stage::Store(_), Outcome::StoreResult(raw)) => {
                        self.finish(AddOutcome::StoreResult(raw))
                    }
                    (Stage::Stopping { .. }, actual) if self.newer && self.reason.is_none() => {
                        self.finish(AddOutcome::ExistingNewer { scan: actual })
                    }
                    (_, actual) => self.finish(AddOutcome::Interrupted {
                        reason: self.reason,
                        actual,
                    }),
                }
            }
            Progress::Lost { .. } => {
                let _physical = self.client.close()?;
            }
            _ => {}
        }
        Ok(())
    }
    fn maintain(&mut self) -> Result<bool, Error> {
        match self.stage {
            Stage::Scan(op) if self.grant => match self.client.next(op, 1) {
                Ok(()) => {
                    self.grant = false;
                    Ok(true)
                }
                Err(error) if temporary(&error) => Ok(false),
                Err(error) => Err(error),
            },
            Stage::ReadyStore => {
                if self.epoch.is_none() || self.client.epoch() != self.epoch {
                    return Err(Fault::StaleGeneration.into());
                }
                match self.client.store(
                    Record {
                        peer: self.peer,
                        expiry: self.expiry,
                        subsystem: Some(HELLO_SUBSYSTEM),
                        key: Some(HELLO_KEY),
                        value: self.frame.as_ref().ok_or(Fault::StaleGeneration)?.bytes(),
                    },
                    1,
                    self.expires,
                ) {
                    Ok(op) => {
                        self.store = Some(op);
                        self.stage = Stage::Store(op);
                        // Client now owns the immutable original request bytes.
                        self.frame = None;
                        Ok(true)
                    }
                    Err(error) if temporary(&error) => Ok(false),
                    Err(error) => Err(error),
                }
            }
            _ => Ok(false),
        }
    }
    /// One caller-driven step. Original native hard bounds precede canonical
    /// Client clock waiting. A dropped future retains this exact owner/cursors.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
    ) -> Poll<Result<AddProgress<'id>, Error>> {
        let result = (|| {
            if let Some(done) = self.take_completion() {
                return Poll::Ready(Ok(AddProgress::Finished(done)));
            }
            if matches!(self.stage, Stage::Done) {
                return Poll::Ready(Ok(AddProgress::Closed));
            }
            // Already settled facts require no new work and survive late waits.
            if let Some(event) = self.client.next_event() {
                self.native(&event)?;
                return Poll::Ready(Ok(AddProgress::Native(event)));
            }
            let now = Instant::now();
            if self.retirement_deadline().is_some_and(|at| now >= at) {
                let actual = self.client.close()?;
                if let Some(event) = actual {
                    return Poll::Ready(Ok(AddProgress::Native(event)));
                }
            }
            if self.retirement_deadline().is_none() && self.hard.is_some_and(|at| now >= at) {
                self.stop_for(Some(Fault::Deadline))?;
                if let Some(done) = self.take_completion() {
                    return Poll::Ready(Ok(AddProgress::Finished(done)));
                }
            }
            // Synchronous cancellation above may itself have settled unsent work.
            if let Some(event) = self.client.next_event() {
                self.native(&event)?;
                return Poll::Ready(Ok(AddProgress::Native(event)));
            }
            if wait.is_some_and(|at| now >= at) {
                return Poll::Ready(Ok(AddProgress::WaitDeadline));
            }
            if self.maintain()? {
                return Poll::Ready(Ok(AddProgress::Admitted));
            }
            let polled = {
                let wake = self
                    .retirement_deadline()
                    .or(self.hard)
                    .into_iter()
                    .chain(wait)
                    .min();
                let mut future = std::pin::pin!(self.client.drive(wake));
                future.as_mut().poll(cx)
            };
            match polled {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Ok(Progress::WaitDeadline)) => {
                    // Re-enter the operation/retirement/caller transition above.
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Ok(event)) => {
                    self.native(&event)?;
                    Poll::Ready(Ok(AddProgress::Native(event)))
                }
            }
        })();
        match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.failure(error))),
            other => other,
        }
    }
    /// Wait cancellation alone never cancels the original scan/store/suffix.
    pub async fn drive(&mut self, wait: Option<Instant>) -> Result<AddProgress<'id>, Error> {
        poll_fn(|cx| self.poll(cx, wait)).await
    }
}
impl Drop for HelloAdd<'_, '_> {
    fn drop(&mut self) {
        if !matches!(self.stage, Stage::Done) {
            let _closed = self.client.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndpointSource, Instance, Limits};
    use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
    use std::sync::Arc;

    const HELLO: &[u8] =
        include_bytes!("../../../crates/gnunet-hello/tests/fixtures/normal.message");

    #[test]
    fn owned_hello_retains_the_allocation_only_within_the_input_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = Arc::new(SystemClock);
        let limit = HELLO.len() + 16;
        let options = Options {
            profile: SignatureProfile::Gnunet029,
            hello: HelloLimits {
                maximum_addresses: 16,
                maximum_input_bytes: limit,
                maximum_address_bytes: HELLO.len(),
            },
            now: clock.sample()?.now,
            bounds: None,
            grace: Duration::from_secs(1),
        };

        for capacity in [HELLO.len(), 2 * limit] {
            let mut instance = Instance::new();
            let source = EndpointSource::unix_with_clock("unused.sock".into(), clock.clone());
            let mut client = Client::new(&mut instance, source, Limits::default())?;
            let mut scratch = [0; HELLO.len()];
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(capacity)?;
            bytes.extend_from_slice(HELLO);
            let original = bytes.as_ptr();
            let fits = bytes.capacity() <= limit;

            let add =
                HelloAdd::start_owned(&mut client, OwnedFrame::new(bytes), &mut scratch, options)?;
            let retained = add
                .frame
                .as_ref()
                .ok_or("HELLO was not retained for STORE")?;
            assert_eq!(retained.bytes(), HELLO);
            assert!(retained.retained_bytes() <= limit);
            assert_eq!(std::ptr::eq(retained.bytes().as_ptr(), original), fits);
        }
        Ok(())
    }
}
