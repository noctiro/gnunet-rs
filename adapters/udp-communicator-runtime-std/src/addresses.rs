//! NAT and interface claims projected onto the communicator's TRANSPORT stream.
mod interfaces;

use gnunet_nat_client_host as nat;
use gnunet_service_runtime::network::PortableEndpoint;
use gnunet_types::Error as Fault;
use gnunet_udp_communicator_host::communicator::{Communicator, Publication, PublicationState};
use gnunet_wire::official::AbsoluteTime;
use std::{
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::Context,
    time::{Duration, Instant},
};
use tokio::time::Sleep;
#[derive(Debug)]
pub(super) enum Failure {
    Core(Fault),
    Nat(nat::Error),
    Network(io::Error),
}
impl From<Fault> for Failure {
    fn from(error: Fault) -> Self {
        Self::Core(error)
    }
}
impl From<nat::Error> for Failure {
    fn from(error: nat::Error) -> Self {
        Self::Nat(error)
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UDP addresses: {self:?}")
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(e) => Some(e),
            Self::Nat(e) => Some(e),
            Self::Network(e) => Some(e),
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Anchor {
    /// Actual shared logical absolute sample; independent of native elapsed.
    pub utc: AbsoluteTime,
    pub native: Instant,
}
#[derive(Clone, Copy, Debug)]
pub(super) struct Reverse<'nat> {
    pub session: nat::Session<'nat>,
    pub epoch: nat::Epoch<'nat>,
    pub ordinal: u64,
    pub remote: SocketAddr,
}
#[derive(Debug)]
pub(super) enum NatRefusal {
    Capacity,
    Classification(io::Error),
}
impl fmt::Display for NatRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity => f.write_str("bounded address claim capacity exhausted"),
            Self::Classification(error) => write!(f, "address classification: {error}"),
        }
    }
}
#[derive(Debug)]
pub(super) enum NatObservation<'nat> {
    None,
    Accepted,
    Rejected {
        address: SocketAddr,
        reason: NatRefusal,
    },
    Retired,
    Reverse(Reverse<'nat>),
}
#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    AddQueued(u32),
    AddWritten(u32),
    RemoveQueued(u32),
    RemoveWritten(u32),
    PublicationUnknown(u32),
    RemovedUnsubmitted(u32),
}
/// Diagnostic counts only. No field proves remote address/HELLO removal.
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Report {
    pub claims: usize,
    pub rows: usize,
    pub pending_publication: bool,
    pub add_queued: u64,
    pub add_written: u64,
    pub remove_queued: u64,
    pub remove_written: u64,
    pub publication_unknown: u64,
    pub nat_losses: u64,
    pub reverse_notifications: u64,
    pub retired_rows: u64,
    pub closing: bool,
    pub failed: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin<'nat> {
    Interface,
    Nat(nat::Session<'nat>, nat::Epoch<'nat>, nat::AddressId<'nat>),
}

#[derive(Clone, Copy)]
struct Claim<'nat> {
    origin: Origin<'nat>,
    address: PortableEndpoint,
    network: u32,
}
struct Row {
    id: u32,
    address: PortableEndpoint,
    network: u32,
    // An ADD was queued on the current stream. Only the publication ticket
    // determines whether the write finished before that stream retired.
    submitted: bool,
}
struct Deadline {
    expires: AbsoluteTime,
    hard: Instant,
    alarm: Pin<Box<Sleep>>,
}
impl Deadline {
    fn new(anchor: Anchor, life: Duration) -> Result<Self, Fault> {
        let hard = anchor.native.checked_add(life).ok_or(Fault::Overflow)?;
        let expires = anchor
            .utc
            .as_micros()
            .checked_add(u64::try_from(life.as_micros()).map_err(|_| Fault::Overflow)?)
            .filter(|at| *at != u64::MAX)
            .ok_or(Fault::Overflow)?;
        if Instant::now() >= hard {
            return Err(Fault::Deadline);
        }
        Ok(Self {
            expires: AbsoluteTime::from_micros(expires),
            hard,
            alarm: Box::pin(tokio::time::sleep_until(hard.into())),
        })
    }
    fn native(&mut self, cx: &mut Context<'_>) -> bool {
        Instant::now() >= self.hard || self.alarm.as_mut().poll(cx).is_ready()
    }
}
struct Publishing {
    row: u32,
    remove: bool,
    ticket: Publication,
    deadline: Option<Deadline>,
}
pub(super) struct Addresses<'nat> {
    maximum: usize,
    lifetime: Duration,
    claims: Vec<Claim<'nat>>,
    rows: Vec<Row>,
    next_id: u32,
    publication: Option<Publishing>,
    last_reverse: Option<(nat::Session<'nat>, nat::Epoch<'nat>, u64)>,
    report: Report,
}
impl<'nat> Addresses<'nat> {
    pub fn new(maximum: usize, lifetime: Duration) -> Result<Self, Failure> {
        if maximum == 0
            || maximum > 4096
            || lifetime.is_zero()
            || lifetime.as_micros() >= u128::from(u64::MAX)
            || Instant::now().checked_add(lifetime).is_none()
        {
            return Err(Fault::InvalidInput.into());
        }
        let mut claims = Vec::new();
        claims
            .try_reserve_exact(maximum)
            .map_err(|_| Fault::Capacity)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(maximum)
            .map_err(|_| Fault::Capacity)?;
        Ok(Self {
            maximum,
            lifetime,
            claims,
            rows,
            next_id: 1,
            publication: None,
            last_reverse: None,
            report: Report::default(),
        })
    }
    fn wanted(&self, address: PortableEndpoint) -> bool {
        self.claims.iter().any(|claim| claim.address == address)
    }
    fn row(&mut self, address: PortableEndpoint, network: u32) -> Result<(), Failure> {
        if self.rows.iter().any(|row| row.address == address) {
            return Ok(());
        }
        if self.rows.len() == self.maximum {
            return Err(Fault::Capacity.into());
        }
        let id = self.next_id;
        let next = id.checked_add(1).ok_or(Fault::Overflow)?;
        self.rows.push(Row {
            id,
            address,
            network,
            submitted: false,
        });
        self.next_id = next;
        Ok(())
    }
    /// Borrow actual progress before Root releases a held callback. Accepted
    /// means copied into bounded original app contexts, never mapping success.
    pub fn observe_nat(
        &mut self,
        registration: &nat::Registration<'nat>,
        progress: &nat::Progress<'nat>,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<NatObservation<'nat>, Failure> {
        match progress {
            nat::Progress::Ended(end) => {
                if end.source.session != registration.session() {
                    return Err(Fault::StaleGeneration.into());
                }
                self.claims.retain(|claim|!matches!(claim.origin,Origin::Nat(session,_,_) if session==end.source.session));
                self.report.nat_losses = self.report.nat_losses.saturating_add(1);
                Ok(NatObservation::Retired)
            }
            nat::Progress::Notification {
                session,
                epoch,
                ordinal,
            } => {
                let notification = registration.notification()?.ok_or(Fault::Stale)?;
                if notification.session != *session
                    || notification.epoch != *epoch
                    || notification.ordinal != *ordinal
                    || !registration.is_current(*epoch)
                {
                    return Err(Fault::StaleGeneration.into());
                }
                match notification.response {
                    nat::ipc::Response::Reverse { remote } => {
                        let original = (*session, *epoch, *ordinal);
                        if self.last_reverse != Some(original) {
                            self.last_reverse = Some(original);
                            self.report.reverse_notifications =
                                self.report.reverse_notifications.saturating_add(1);
                        }
                        Ok(NatObservation::Reverse(Reverse {
                            session: *session,
                            epoch: *epoch,
                            ordinal: *ordinal,
                            remote: remote.address().socket_addr().ok_or(Fault::InvalidInput)?,
                        }))
                    }
                    nat::ipc::Response::AddressChange {
                        add_remove,
                        address,
                        ..
                    } => {
                        let Some(id) = notification.address_id else {
                            if add_remove != 1 {
                                return Ok(NatObservation::Accepted);
                            }
                            return Err(Fault::Stale.into());
                        };
                        let origin = Origin::Nat(*session, *epoch, id);
                        if add_remove == 1 && !self.report.closing {
                            let socket =
                                address.address().socket_addr().ok_or(Fault::InvalidInput)?;
                            if let Ok(address) = PortableEndpoint::new(socket)
                                && !self.claims.iter().any(|claim| claim.origin == origin)
                            {
                                if self.claims.len() == self.maximum
                                    || (!self.rows.iter().any(|row| row.address == address)
                                        && self.rows.len() == self.maximum)
                                {
                                    return Ok(NatObservation::Rejected {
                                        address: socket,
                                        reason: NatRefusal::Capacity,
                                    });
                                }
                                let network = match classify(socket) {
                                    Ok(network) => network,
                                    Err(error) => {
                                        return Ok(NatObservation::Rejected {
                                            address: socket,
                                            reason: NatRefusal::Classification(error),
                                        });
                                    }
                                };
                                self.row(address, network)?;
                                self.claims.push(Claim {
                                    origin,
                                    address,
                                    network,
                                });
                            }
                        } else if add_remove != 1 {
                            self.claims.retain(|claim| claim.origin != origin);
                        }
                        Ok(NatObservation::Accepted)
                    }
                }
            }
            _ => Ok(NatObservation::None),
        }
    }
    /// Explicit unsupported/caller-handled reversal release, checked against the
    /// exact held callback. This is not reversal completion or a new private ACK.
    pub fn release_reverse(
        &mut self,
        registration: &mut nat::Registration<'nat>,
        original: Reverse<'nat>,
    ) -> Result<(), Failure> {
        let notification = registration.notification()?.ok_or(Fault::NotReady)?;
        if notification.session != original.session
            || notification.epoch != original.epoch
            || notification.ordinal != original.ordinal
            || !registration.is_current(original.epoch)
        {
            return Err(Fault::StaleGeneration.into());
        }
        let nat::ipc::Response::Reverse { remote } = notification.response else {
            return Err(Fault::Stale.into());
        };
        if remote.address().socket_addr().ok_or(Fault::InvalidInput)? != original.remote {
            return Err(Fault::Stale.into());
        }
        registration.release_notification()?;
        Ok(())
    }
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        let expired = self
            .publication
            .as_mut()
            .and_then(|pending| pending.deadline.as_mut())
            .is_some_and(|deadline| deadline.native(cx));
        if expired {
            self.report.failed = true;
            return Err(Fault::Deadline.into());
        }
        Ok(())
    }
    pub fn check_time(&mut self, now: AbsoluteTime) -> Result<(), Failure> {
        if self
            .publication
            .as_ref()
            .and_then(|pending| pending.deadline.as_ref())
            .is_some_and(|deadline| now >= deadline.expires)
        {
            self.report.failed = true;
            return Err(Fault::Deadline.into());
        }
        Ok(())
    }
    fn observe_publication(&mut self, comm: &Communicator<'_>) -> Result<Option<Event>, Failure> {
        let Some(pending) = self.publication.as_ref() else {
            return Ok(None);
        };
        match comm.publication(&pending.ticket)? {
            PublicationState::Pending => Ok(None),
            state => {
                let pending = self.publication.take().ok_or(Fault::Stale)?;
                let index = self
                    .rows
                    .iter()
                    .position(|row| row.id == pending.row)
                    .ok_or(Fault::Stale)?;
                if state == PublicationState::Retired {
                    self.rows[index].submitted = false;
                    self.report.publication_unknown =
                        self.report.publication_unknown.saturating_add(1);
                    return Ok(Some(Event::PublicationUnknown(pending.row)));
                }
                if pending.remove {
                    self.rows.remove(index);
                    self.report.remove_written = self.report.remove_written.saturating_add(1);
                    Ok(Some(Event::RemoveWritten(pending.row)))
                } else {
                    self.report.add_written = self.report.add_written.saturating_add(1);
                    Ok(Some(Event::AddWritten(pending.row)))
                }
            }
        }
    }
    fn publish(
        &mut self,
        comm: &mut Communicator<'_>,
        anchor: Option<Anchor>,
    ) -> Result<Option<Event>, Failure> {
        if self.publication.is_some() {
            return Ok(None);
        }
        if let Some(index) = self.rows.iter().position(|row| !self.wanted(row.address)) {
            if !self.rows[index].submitted {
                let row = self.rows.remove(index);
                return Ok(Some(Event::RemovedUnsubmitted(row.id)));
            }
            if !comm.transport_ready() {
                return Ok(None);
            }
            let id = self.rows[index].id;
            let deadline = anchor
                .map(|anchor| Deadline::new(anchor, self.lifetime))
                .transpose()?;
            match comm.withdraw(id) {
                Ok(ticket) => {
                    self.publication = Some(Publishing {
                        row: id,
                        remove: true,
                        ticket,
                        deadline,
                    });
                    self.report.remove_queued = self.report.remove_queued.saturating_add(1);
                    return Ok(Some(Event::RemoveQueued(id)));
                }
                Err(Fault::WouldBlock) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        if self.report.closing || self.report.failed || !comm.transport_ready() {
            return Ok(None);
        }
        let Some(anchor) = anchor else {
            return Ok(None);
        };
        if let Some(claim) = self
            .claims
            .iter()
            .find(|claim| !self.rows.iter().any(|row| row.address == claim.address))
            .copied()
        {
            if self.rows.len() == self.maximum {
                return Ok(None);
            }
            self.row(claim.address, claim.network)?;
        }
        if let Some(index) = self
            .rows
            .iter()
            .position(|row| !row.submitted && self.wanted(row.address))
        {
            let deadline = Deadline::new(anchor, self.lifetime)?;
            let row = &self.rows[index];
            match comm.advertise(row.id, row.address, row.network, u64::MAX) {
                Ok(ticket) => {
                    self.publication = Some(Publishing {
                        row: row.id,
                        remove: false,
                        ticket,
                        deadline: Some(deadline),
                    });
                    self.rows[index].submitted = true;
                    self.report.add_queued = self.report.add_queued.saturating_add(1);
                    return Ok(Some(Event::AddQueued(self.rows[index].id)));
                }
                Err(Fault::WouldBlock) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }
    /// Observe a completion or submit one update. Only a new ADD requires an anchor.
    pub fn advance(
        &mut self,
        comm: &mut Communicator<'_>,
        anchor: Option<Anchor>,
    ) -> Result<Option<Event>, Failure> {
        if let Some(event) = self.observe_publication(comm)? {
            return Ok(Some(event));
        }
        if let Some(anchor) = anchor {
            self.check_time(anchor.utc)?;
        }
        self.publish(comm, anchor)
    }
    /// Retire all claims without discarding pending writes.
    pub fn begin_close(&mut self) {
        if self.report.closing {
            return;
        }
        self.report.closing = true;
        self.claims.clear();
    }
    /// Retire writes on the old stream. The replacement sends fresh ADDs for
    /// current claims; TRANSPORT owns the former registration's lifetime.
    pub fn transport_lost(&mut self, comm: &Communicator<'_>) -> Result<(), Failure> {
        if comm.transport_attached() || comm.is_closed() {
            return Err(Fault::NotReady.into());
        }
        let _ = self.observe_publication(comm)?;
        if self.publication.is_some() {
            return Err(Fault::NotReady.into());
        }
        for row in &mut self.rows {
            row.submitted = false;
        }
        Ok(())
    }
    /// Local diagnostic only: desired updates and original retained work have
    /// settled. This does not prove a remote address/HELLO was applied/removed.
    pub fn idle(&self) -> bool {
        self.publication.is_none()
            && self
                .rows
                .iter()
                .all(|row| self.wanted(row.address) && row.submitted)
            && self.claims.iter().all(|claim| {
                self.rows
                    .iter()
                    .any(|row| row.address == claim.address && row.submitted)
            })
    }
    /// Call only with the original communicator after its actual local physical
    /// teardown. This records source retirement, never a remote withdrawal ACK.
    pub fn retire_comm(&mut self, comm: &Communicator<'_>) -> Result<(), Failure> {
        if !comm.is_quiescent() {
            return Err(Fault::NotReady.into());
        }
        self.begin_close();
        let _ = self.observe_publication(comm)?;
        self.report.retired_rows = self
            .report
            .retired_rows
            .saturating_add(self.rows.len() as u64);
        self.rows.clear();
        Ok(())
    }
    pub fn report(&self) -> Report {
        Report {
            claims: self.claims.len(),
            rows: self.rows.len(),
            pending_publication: self.publication.is_some(),
            ..self.report
        }
    }
}
