//! Colocated Journal port for the shared DV sender range scheduler.
use super::{Clock, Error, Instant, Journal, SENDER_RESERVATION_SIZE, Server, Span};
use gnunet_transport::{PeerId, dv_bridge::Source};
use gnunet_transport_dv_bridge_host::session::schedule::{CommittedRange, Scope};
use gnunet_transport_dv_runtime_host::{Budget, EpochId};
use gnunet_wire::official::AbsoluteTime;

/// Original verified identity, actor and Engine source for one DV epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DvScope<'id> {
    source: Source,
    actor: EpochId<'id>,
    peer: PeerId,
    expires: AbsoluteTime,
}

impl<'id> DvScope<'id> {
    pub(crate) const fn new(
        source: Source,
        actor: EpochId<'id>,
        peer: PeerId,
        expires: AbsoluteTime,
    ) -> Self {
        Self {
            source,
            actor,
            peer,
            expires,
        }
    }

    pub(crate) fn current(&self, server: &Server, actor: EpochId<'id>) -> Option<&Self> {
        (self.actor == actor && self.accepting(server)).then_some(self)
    }

    fn accepting(&self, server: &Server) -> bool {
        server.dv_source_accepting() && server.engine().dv_current_source() == Some(&self.source)
    }
}

impl Scope for DvScope<'_> {
    fn peer(&self) -> PeerId {
        self.peer
    }

    fn expires(&self) -> AbsoluteTime {
        self.expires
    }
}

/// The original prepared Journal transaction for this DV source and budget.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DvRequest<'id> {
    scope: DvScope<'id>,
    transaction: u64,
    until: AbsoluteTime,
    hard: Instant,
}

/// One known committed interval. The scheduler owns scalar issuance and may
/// burn this receipt when the original source or deadline no longer permits it.
pub(crate) struct DvCommit<'id> {
    request: DvRequest<'id>,
    span: Span,
    generation: u64,
}

impl<'id> DvCommit<'id> {
    pub(crate) const fn request(&self) -> &DvRequest<'id> {
        &self.request
    }
}

impl<'id> CommittedRange<DvRequest<'id>> for DvCommit<'id> {
    fn request(&self) -> &DvRequest<'id> {
        self.request()
    }

    fn span(&self) -> Span {
        self.span
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn is_dv(&self) -> bool {
        true
    }
}

/// Reserve only for the original bound source and budget; no scalar is issued
/// here. The shared scheduler checks the same deadlines again after this
/// blocking commit, and the Journal keeps Unknown fenced under its original
/// transaction. Even an expired successful return has consumed its highwater.
pub(crate) fn reserve_dv<'id>(
    journal: &mut Journal,
    clock: &mut Clock,
    server: &Server,
    scope: &DvScope<'id>,
    budget: Budget,
) -> Result<Option<DvCommit<'id>>, Error> {
    if !scope.accepting(server) {
        return Err(Error::Stale);
    }
    if journal.has_deferred() {
        return Err(Error::OutcomeUnknown);
    }
    if Instant::now() >= budget.hard {
        return Ok(None);
    }
    let times = clock.sample()?;
    if Instant::now() >= budget.hard
        || times.absolute() >= budget.until
        || times.absolute() >= scope.expires
    {
        return Ok(None);
    }
    let minimum = times.absolute().as_micros();
    let (mut transaction, span) =
        match journal.prepare_monotime_span(minimum, SENDER_RESERVATION_SIZE) {
            Ok(prepared) => prepared,
            Err(Error::WouldBlock) => return Ok(None),
            Err(error) => return Err(error),
        };
    if Instant::now() >= budget.hard {
        journal.abort_prepared(&mut transaction)?;
        return Ok(None);
    }
    let request = DvRequest {
        scope: scope.clone(),
        transaction: transaction.number(),
        until: budget.until,
        hard: budget.hard,
    };
    journal.commit_or_defer(transaction)?;
    Ok(Some(DvCommit {
        request,
        span,
        generation: journal.generation(),
    }))
}
