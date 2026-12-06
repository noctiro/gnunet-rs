//! Standalone reservation and Engine ports for the shared DV scheduler.
use crate::{
    Failure, Failures,
    generation::retirement::{RangeOrigin, ReservationOutcome},
    generation::{self, CommittedRange, Purpose, Request, Reservations},
    owner::{Event as OwnerEvent, Owner},
    sender::DvScope,
    time::Bounds,
};
use gnunet_transport::{PeerId, monotime::Span};
use gnunet_transport_dv_bridge_host::session::schedule::{self, ClockFailure, Scope};
use gnunet_transport_dv_runtime_host as actor;
use gnunet_types::{Entropy, Error as Fault};
use gnunet_wire::official::AbsoluteTime;
use std::task::{Context, Poll};

pub use schedule::{Interest, Limits};

/// Shared scheduler using the standalone original Engine and worker receipts.
pub type Scheduler<'id, 'pils, 'owner> =
    schedule::Scheduler<'id, 'pils, DvScope<'owner>, Request, CommittedRange>;

/// Scheduler results carrying the standalone original reservation request.
pub type Event<'id> = schedule::Event<'id, Request>;

impl Scope for DvScope<'_> {
    fn peer(&self) -> PeerId {
        PeerId(*self.identity().peer().as_bytes())
    }

    fn expires(&self) -> AbsoluteTime {
        self.identity().expiration()
    }
}

impl schedule::CommittedRange<Request> for CommittedRange {
    fn request(&self) -> &Request {
        self.request()
    }

    fn span(&self) -> Span {
        self.span()
    }

    fn generation(&self) -> u64 {
        self.generation()
    }

    fn is_dv(&self) -> bool {
        self.purpose() == Purpose::Dv
            && matches!(self.request().kind(), generation::Kind::Range { purpose: Purpose::Dv, span } if span == self.span())
    }
}

/// Route only the matching original range outcome; other owner events stay in place.
pub fn observe_owner<'id, 'source, 'pils, 'owner, 'slots, 'out, J, E: Entropy, const N: usize>(
    scheduler: &mut Scheduler<'id, 'pils, 'owner>,
    runtime: &mut actor::Runtime<'id, 'source, 'pils, 'slots, 'out, J, N>,
    owner: &Owner<'owner, E>,
    input: &mut Option<OwnerEvent<'owner>>,
) -> Option<Event<'id>> {
    match input.as_ref()? {
        OwnerEvent::DvRange { original, actual }
            if original.request() == actual.request()
                && scheduler.claims_request(original.scope(), original.request()) =>
        {
            let OwnerEvent::DvRange { original, actual } = input.take()? else {
                return None;
            };
            scheduler.observe_range(runtime, owner.dv_scope().as_ref(), original.scope(), actual)
        }
        OwnerEvent::ReservationRetired(ReservationOutcome::RangeBurned { original, actual })
            if original.request() == actual.request()
                && matches!(original.origin(), RangeOrigin::Dv(scope) if scheduler.claims_request(scope, original.request())) =>
        {
            let OwnerEvent::ReservationRetired(ReservationOutcome::RangeBurned {
                original,
                actual,
            }) = input.take()?
            else {
                return None;
            };
            let RangeOrigin::Dv(scope) = original.origin() else {
                return None;
            };
            scheduler.observe_burned(scope, actual)
        }
        _ => None,
    }
}

/// Drive shared DV scheduling. The standalone owner remains the sole worker poller.
pub fn poll<
    'id,
    'source,
    'pils,
    'owner,
    'slots,
    'out,
    J,
    E: Entropy,
    P: Entropy,
    const N: usize,
>(
    scheduler: &mut Scheduler<'id, 'pils, 'owner>,
    cx: &mut Context<'_>,
    runtime: &mut actor::Runtime<'id, 'source, 'pils, 'slots, 'out, J, N>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    entropy: &mut P,
    observe: &mut impl FnMut(OwnerEvent<'owner>),
) -> Poll<Result<Event<'id>, Failure>> {
    let current = owner.dv_scope();
    let result = scheduler.poll(
        cx,
        runtime,
        current.as_ref(),
        entropy,
        &mut |scope, budget| {
            let bounds = Bounds {
                expires: budget.until.as_micros(),
                hard: budget.hard,
            };
            match owner.request_dv_range(reservations, scope, bounds, observe) {
                Ok(request) => Ok(Some(request)),
                Err(error) if busy(&error) => Ok(None),
                Err(error) => Err(error),
            }
        },
    );
    match result {
        Poll::Ready(Err(error)) => match error.downcast::<ClockFailure>() {
            Ok(original) => {
                let mut cleanup = owner.stop(observe);
                cleanup.extend(scheduler.take_cleanup_error());
                Poll::Ready(Err(Box::new(Failures {
                    original: Some(Box::new(original.cause())),
                    cleanup,
                })))
            }
            Err(error) => Poll::Ready(Err(error)),
        },
        result => result,
    }
}

fn busy(error: &Failure) -> bool {
    error
        .downcast_ref::<Fault>()
        .is_some_and(|e| *e == Fault::WouldBlock)
        || matches!(
            error.downcast_ref::<generation::Error>(),
            Some(generation::Error::Protocol(Fault::WouldBlock))
        )
}
