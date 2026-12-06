//! Bounded application-flow ownership; no packet injection or endpoint synthesis.
use super::{Error, PacketExposure, PendingOutput, SubmissionError, core, input};
use gnunet_apple_dns_proxy::{FlowId, ReadDatagram, UdpFlow};
use gnunet_resources::{PackedEntry, PackedSlot, PackedSlots};
use gnunet_types::Error as Fault;
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
};
use tokio::time::{Instant, Sleep};
mod multicast;
mod poll;
mod state;
use state::{FlowState, Phase};

pub use gnunet_dns_config::flows::FlowLimits;
/// Refused admission preserves the same native flow for explicit retirement.
#[derive(Debug)]
pub struct RejectedFlow {
    /// Pre-admission error; no flow was added to this source.
    pub error: io::Error,
    /// Original SDK owner; it has not been replaced or rebound.
    pub flow: UdpFlow,
}
/// Closed flow directions and retired callback loans, without a provider ACK.
#[derive(Debug, Default)]
pub struct FlowRetirement {
    /// Number of original flows whose callback loans actually retired.
    pub retired: u64,
    /// Datagrams refused by the bounded native read adapter.
    pub refused: u64,
    /// First SDK operation failure, independent of callback retirement.
    pub first_error: Option<io::Error>,
    /// First failed callback retirement receipt; subsequent faults are counted.
    pub first_retirement: Option<gnunet_apple_dns_proxy::Retirement>,
    /// Number of failed callback retirement receipts.
    pub retirement_failures: u64,
    /// Multicast replies actually accepted by the original application's SDK write.
    pub multicast_writes_accepted: u64,
    /// Accepted multicast writes whose deadline or flow had already closed.
    pub multicast_writes_late: u64,
}
impl FlowRetirement {
    /// Whether any observed operation or callback retirement failed.
    pub fn has_failure(&self) -> bool {
        self.first_error.is_some() || self.retirement_failures != 0
    }
}
struct Entry<'id> {
    flow: UdpFlow,
    state: FlowState<'id>,
    reading: bool,
    buffered: VecDeque<ReadDatagram>,
    multicast: Option<multicast::Exchange>,
}

impl<'id> Entry<'id> {
    fn take_read(&mut self) -> Option<ReadDatagram> {
        if self.multicast.is_none() {
            return self.buffered.pop_front();
        }
        // A group exchange can keep its original callbacks for its entire
        // deadline. Unicast datagrams in the same bounded batch stay eligible,
        // in their original order, while later group requests wait.
        let ready = self
            .buffered
            .iter()
            .position(|datagram| matches!(datagram, ReadDatagram::Unicast(_)))?;
        self.buffered.remove(ready)
    }

    fn can_write(&self) -> bool {
        self.state.can_write()
            && self.flow.writable()
            && !self
                .multicast
                .as_ref()
                .is_some_and(multicast::Exchange::reserves_write)
    }

    fn check_write(&self) -> Result<(), Fault> {
        if !matches!(self.state.phase(), Phase::Open) {
            return Err(Fault::StaleGeneration);
        }
        if !self.can_write() {
            return Err(Fault::WouldBlock);
        }
        Ok(())
    }

    fn submit(
        &mut self,
        reply: core::PreparedReply<'_, 'id>,
        until: Instant,
        permit: input::ReplyPermit<'id>,
    ) -> Result<(), (SubmissionError, input::ReplyPermit<'id>)> {
        let effect = reply.effect();
        if let Err(error) = permit.check(effect) {
            return Err((SubmissionError::Prepare(error), permit));
        }
        let (identity, route) = permit.into_parts();
        #[cfg(not(any(dns_raw_sources, test)))]
        let input::ReplyOwner::Flow(endpoint) = route;
        #[cfg(any(dns_raw_sources, test))]
        let input::ReplyOwner::Flow(endpoint) = route else {
            return Err((
                SubmissionError::Prepare(Fault::StaleGeneration),
                identity.with_owner(route),
            ));
        };
        let refused = |error, endpoint| {
            (
                SubmissionError::Admit(error),
                identity.with_owner(input::ReplyOwner::Flow(endpoint)),
            )
        };
        let dns = reply.dns();
        let reservation = match self.state.begin(effect, dns.len(), Instant::now(), until) {
            Ok(reservation) => reservation,
            Err(error) => return Err(refused(error.into(), endpoint)),
        };
        match self.flow.begin_write(dns, endpoint) {
            Ok(()) => {
                reservation.submitted();
                Ok(())
            }
            Err(rejected) => {
                let (error, endpoint) = rejected.into_parts();
                if error.kind() != io::ErrorKind::WouldBlock {
                    self.stop(Fault::Closed, false);
                }
                Err(refused(error.into(), endpoint))
            }
        }
    }

    fn stop(&mut self, reason: Fault, notified: bool) {
        self.state.stop(reason, notified);
        self.close_io();
    }

    fn close_io(&mut self) {
        if let Some(exchange) = &mut self.multicast {
            exchange.stop(&mut self.flow);
        }
        self.flow.request_close();
        self.buffered = VecDeque::new();
    }
}
pub(super) struct Flows<'id> {
    entries: PackedSlots<Entry<'id>>,
    by_id: HashMap<FlowId, PackedSlot>,
    limits: FlowLimits,
    closing: bool,
    report: Option<FlowRetirement>,
    cursor: usize,
    timer: Pin<Box<Sleep>>,
}
impl<'id> Flows<'id> {
    pub fn new(limits: FlowLimits) -> Result<Self, Fault> {
        limits.validate()?;
        Ok(Self {
            entries: PackedSlots::new(limits.flows)?,
            by_id: HashMap::new(),
            limits,
            closing: false,
            report: Some(FlowRetirement::default()),
            cursor: 0,
            timer: Box::pin(tokio::time::sleep_until(Instant::now())),
        })
    }
    fn reserve(&mut self, id: FlowId) -> io::Result<PackedEntry<'_, Entry<'id>>> {
        if self.closing {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.by_id.contains_key(&id) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if self.entries.is_full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.by_id.try_reserve(1).map_err(io::Error::other)?;
        self.entries
            .reserve_entry_with_floor(1)
            .map_err(io::Error::other)
    }

    #[expect(
        clippy::result_large_err,
        reason = "Pre-admission refusal preserves the original SDK owner without a fallible error allocation"
    )]
    pub fn insert(&mut self, mut flow: UdpFlow) -> Result<(), RejectedFlow> {
        let id = flow.id();
        let open_timeout = self.limits.open_timeout;
        let entry = match self.reserve(id) {
            Ok(entry) => entry,
            Err(error) => return Err(RejectedFlow { error, flow }),
        };
        let Some(until) = Instant::now().checked_add(open_timeout) else {
            return Err(RejectedFlow {
                error: io::ErrorKind::InvalidInput.into(),
                flow,
            });
        };
        if let Err(error) = flow.begin_open() {
            return Err(RejectedFlow { error, flow });
        }
        let slot = entry.insert(Entry {
            flow,
            state: FlowState::opening(until),
            reading: false,
            buffered: VecDeque::new(),
            multicast: None,
        });
        let prior = self.by_id.insert(id, slot);
        debug_assert!(prior.is_none());
        Ok(())
    }
    fn remove_retired(&mut self, slot: PackedSlot) {
        if let Some(entry) = self.entries.remove(slot) {
            let prior = self.by_id.remove(&entry.flow.id());
            debug_assert_eq!(prior, Some(slot));
        }
        if self.entries.is_empty() {
            self.by_id = HashMap::new();
        } else if !self.closing {
            self.entries.reclaim_sparse_capacity_above(1);
        }
    }
    pub fn initialized(&self) -> bool {
        !self.closing
    }
    pub fn writable(&self) -> bool {
        !self.closing && self.entries.values().any(Entry::can_write)
    }
    pub fn pending_outputs(&self) -> impl Iterator<Item = PendingOutput<'id>> + '_ {
        self.entries.ordered_from(0).filter_map(|(_, entry)| {
            let output = entry.state.pending()?;
            Some(PendingOutput {
                effect: output.effect,
                exposure: PacketExposure::FlowWritePending,
                total: output.bytes,
            })
        })
    }
    pub fn submit(
        &mut self,
        engine: &mut core::Engine<'id>,
        until: Instant,
        permit: input::ReplyPermit<'id>,
    ) -> Result<core::Effect<'id>, (SubmissionError, input::ReplyPermit<'id>)> {
        let Some(entry) = permit
            .flow_id()
            .and_then(|id| self.by_id.get(&id))
            .and_then(|&slot| self.entries.get_mut(slot))
        else {
            return Err((SubmissionError::Prepare(Fault::StaleGeneration), permit));
        };
        if let Err(error) = entry.check_write() {
            return Err((SubmissionError::Prepare(error), permit));
        }
        let prepared = match engine.prepare_source(permit.request()) {
            Ok(prepared) => prepared,
            Err(error) => return Err((SubmissionError::Prepare(error), permit)),
        };
        let effect = prepared.effect();
        match entry.submit(prepared, until, permit) {
            Ok(()) => Ok(effect),
            Err((error, permit)) => Err((error.rollback(engine, effect), permit)),
        }
    }
    pub fn cancel_output(&mut self, request: core::Request<'id>) -> Result<(), Error> {
        let entry = self
            .entries
            .values_mut()
            .find(|entry| {
                entry
                    .state
                    .pending()
                    .is_some_and(|output| output.effect.request() == request)
            })
            .ok_or(Fault::StaleGeneration)?;
        if entry.state.expire(Instant::now()) {
            entry.close_io();
        } else {
            entry.stop(Fault::Cancelled, false);
        }
        Ok(())
    }
    fn failure(&mut self, error: io::Error) {
        if let Some(report) = &mut self.report
            && report.first_error.is_none()
        {
            report.first_error = Some(error);
        }
    }
    pub fn close(&mut self) {
        self.closing = true;
        for entry in self.entries.values_mut() {
            entry.stop(Fault::Closed, true);
        }
    }
}
