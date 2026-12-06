//! Standard 780 generation for the peer configured when the service starts.
use crate::{Error, GenerateFacts, Limits, run::Targets};
use gnunet_secretsharing::{self as math, LocalShare, LocalShareJob};
use gnunet_service_runtime::clock::{Deadline, RuntimeClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::secretsharing as ipc;
use std::{
    future::Future,
    mem::size_of,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};
use zeroize::Zeroizing;

const RESPONSE_BYTES: usize = ipc::SINGLETON_SECRET_READY_FRAME_SIZE;

fn target_time(original: Targets, clock: &dyn RuntimeClock) -> Result<u64, Fault> {
    if Instant::now() >= original.hard {
        return Err(Fault::Deadline);
    }
    let now = clock.sample()?.now.as_micros();
    if Instant::now() >= original.hard || now >= original.canonical {
        return Err(Fault::Deadline);
    }
    Ok(now)
}

/// Singleton request bound to the configured participant.
pub(crate) struct Request {
    session: [u8; 64],
    start: u64,
    deadline: u64,
    peer: [u8; 32],
}
impl Request {
    pub(crate) fn new(
        raw: ipc::Generate<'_>,
        limits: Limits,
        peer: [u8; 32],
    ) -> Result<Self, Error> {
        let participants = raw.participants()?;
        if raw.start >= raw.deadline
            || raw.threshold == 0
            || usize::from(raw.threshold) > limits.decrypt.peers
            || participants.len() > limits.decrypt.peers
        {
            return Err(Fault::InvalidInput.into());
        }
        if raw.threshold != 1 || !(participants.is_empty() || participants == [peer]) {
            return Err(Fault::Unsupported.into());
        }
        Ok(Self {
            session: *raw.session,
            start: raw.start,
            deadline: raw.deadline,
            peer,
        })
    }
}

struct Random {
    error: Option<getrandom::Error>,
    hard: Instant,
}

impl math::Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Fault> {
        if self.error.is_some() {
            bytes.fill(0);
            return Err(Fault::EntropyUnavailable);
        }
        if Instant::now() >= self.hard {
            bytes.fill(0);
            return Err(Fault::Deadline);
        }
        getrandom::fill(bytes).map_err(|error| {
            bytes.fill(0);
            self.error = Some(error);
            Fault::EntropyUnavailable
        })?;
        if Instant::now() >= self.hard {
            bytes.fill(0);
            return Err(Fault::Deadline);
        }
        Ok(())
    }
}

/// Original response storage remains zeroizing through secure queue admission.
pub(crate) struct Generated {
    frame: Zeroizing<[u8; RESPONSE_BYTES]>,
}
impl Generated {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.frame.as_ref()
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "One bounded arithmetic job is stored inline without allocation"
)]
enum State {
    Preparing(LocalShareJob),
    Ready(Generated),
    Delivered,
}

/// Only the public peer identity is needed after admission. Private arithmetic
/// and the encoded share remain in this owner until delivery or cancellation.
pub(crate) struct Singleton {
    clock: Arc<dyn RuntimeClock>,
    original: Targets,
    units: u16,
    order: ipc::IndexOrder,
    state: State,
    start_wait: Option<Deadline>,
    random: Random,
    report: GenerateFacts,
}
impl Singleton {
    // The fixed owner includes its largest state and the start waiter. Budget
    // the timer plus the transient encoded response and the IPC queue copy.
    const STORAGE_BYTES: usize = size_of::<Self>()
        + size_of::<tokio::time::Sleep>()
        + 2 * size_of::<usize>()
        + 2 * RESPONSE_BYTES;

    pub(crate) fn new(
        clock: Arc<dyn RuntimeClock>,
        request: Request,
        limits: Limits,
        original: Targets,
    ) -> Result<Self, Error> {
        let original = original.deadline(clock.as_ref(), request.deadline)?;
        if request.start >= original.canonical {
            return Err(Fault::Deadline.into());
        }
        if limits.frame_bytes < RESPONSE_BYTES || limits.operation_bytes < Self::STORAGE_BYTES {
            return Err(Fault::Capacity.into());
        }
        let job = LocalShareJob::new(&math::Group::new()?, limits.decrypt.math)?;
        Ok(Self {
            clock,
            original,
            units: limits.decrypt.math.units_per_turn,
            order: limits.index_order,
            state: State::Preparing(job),
            start_wait: None,
            random: Random {
                error: None,
                hard: original.hard,
            },
            report: GenerateFacts {
                session: request.session,
                start: request.start,
                deadline: request.deadline,
                identity: request.peer,
                entropy_error: None,
                completed: false,
            },
        })
    }

    fn poll_start(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let start = self.report.start;
        // A waiter may become ready before a clock rollback. Re-arm once on
        // the same target; an unstable source cannot spin here or release early.
        for _ in 0..2 {
            if target_time(self.original, self.clock.as_ref())? >= start {
                return Poll::Ready(Ok(()));
            }
            if self.start_wait.is_none() {
                self.start_wait = Some(Deadline::at(
                    self.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(start),
                )?);
            }
            let wait = self.start_wait.as_mut().ok_or(Fault::NotReady)?;
            std::task::ready!(Pin::new(wait).poll(cx))?;
            self.start_wait = None;
        }
        if target_time(self.original, self.clock.as_ref())? >= start {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(Fault::TimeUncertain.into()))
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Generated>, Error>> {
        match &mut self.state {
            State::Preparing(job) => {
                self.original.check(self.clock.as_ref())?;
                if job.advance(&mut self.random, self.units)? == math::Progress::Ready {
                    self.state = State::Ready(encode_share(
                        self.report.identity,
                        &job.take_result()?,
                        self.order,
                    )?);
                }
                // Yield after every bounded work turn, including the last, so
                // IPC can observe cancellation before the share is released.
                return Poll::Ready(Ok(None));
            }
            State::Ready(_) => {}
            State::Delivered => return Poll::Ready(Err(Fault::Closed.into())),
        }
        std::task::ready!(self.poll_start(cx))?;
        let State::Ready(generated) = std::mem::replace(&mut self.state, State::Delivered) else {
            return Poll::Ready(Err(Fault::NotReady.into()));
        };
        self.report.completed = true;
        Poll::Ready(Ok(Some(generated)))
    }

    /// Consume all remaining work, including an unsent private response or waiter.
    pub(crate) fn close(mut self) -> GenerateFacts {
        if let State::Preparing(job) = &mut self.state {
            job.cancel();
        }
        self.report.entropy_error = self.random.error.take();
        self.report
    }
}

// Shape formation is private to the actual completed singleton owner. It is
// not a constructor of a remote-qualified DKG or FAIR certificate.
fn encode_share(
    peer: [u8; 32],
    share: &LocalShare,
    order: ipc::IndexOrder,
) -> Result<Generated, Error> {
    let public = share.commitment().to_bytes();
    let secret = share.secret().to_bytes();
    let mut generated = Generated {
        frame: Zeroizing::new([0; RESPONSE_BYTES]),
    };
    ipc::ShareEncoder {
        threshold: 1,
        my_peer: 0,
        public_key: &public,
        secret: &secret,
        peers: 1,
        order,
    }
    .encode_secret_ready(generated.frame.as_mut(), |_| ipc::ShareRow {
        peer,
        sigma: public,
        original_index: 0,
    })?;
    Ok(generated)
}

#[cfg(test)]
mod tests;
