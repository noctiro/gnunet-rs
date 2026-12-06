//! Original virtual transmit intent across durable stamp admission.
use crate::{Actor, Bridge, Cause, Error, Origin, SendVirtual, VirtualIntent};
use gnunet_transport::Times;
use gnunet_transport_dv_runtime_host as actor;
use gnunet_transport_ipc_host::Server;
use gnunet_types::{Entropy, Error as Fault};

/// The host scope that lends its original server and consumes durable stamps.
/// The session never drives a reservation worker or manufactures a receipt.
pub trait Port<A> {
    /// Original host failure, including bridge failures from this turn.
    type Error: From<Error>;

    /// Sample this source's original native monotonic epoch and canonical UTC.
    fn times(&mut self) -> Result<Times, Self::Error>;

    /// Borrow the original server after checking that the source remains live.
    fn server(&mut self) -> Result<&mut Server, Self::Error>;

    /// Consume one real stamp from this source's committed DV range for the
    /// original budget. `None` leaves the original transmit intent pending.
    fn take_stamp(
        &mut self,
        actor: &mut A,
        budget: actor::Budget,
    ) -> Result<Option<u64>, Self::Error>;
}

/// Actual progress only; waiting is neither a new request nor successful send.
pub enum Progress<'id> {
    /// No original packet is ready for Actor admission.
    Idle,
    /// Same original packet/budget waits for actual committed DV range.
    WaitingForRange,
    /// Original retired never-admitted staging was actually discarded.
    Retired,
    /// Same packet/lease admitted to real Actor with a real persisted stamp.
    Submitted(actor::Token<'id>),
    /// Actual zero-admission refusal, preserving the original opaque metadata.
    Refused(actor::Refused<Origin>),
}
/// One bounded original range wait. The immutable parent Job budget is captured
/// once; lack of range/Actor capacity cannot renew it or emit a second output.
#[derive(Default)]
pub struct Transmit<'id> {
    waiting: Option<VirtualIntent<'id>>,
}
impl<'id> Transmit<'id> {
    /// No source, worker, entropy, clock or allocation is created.
    pub const fn new() -> Self {
        Self { waiting: None }
    }
    /// Source retirement drops only never-submitted interest. Bridge/Engine keep
    /// exact original cleanup obligations; no worker/native receipt is forged.
    pub fn close(&mut self) {
        self.waiting = None;
    }
    /// Recheck the original intent before taking a committed stamp from the
    /// host, then submit it to the actor in the same synchronous turn.
    pub fn drive<'source, 'pils, 'slots, 'out, P, const N: usize>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, 'source, 'pils, 'slots, 'out, N>,
        host: &mut P,
        entropy: &mut impl Entropy,
    ) -> Result<Progress<'id>, P::Error>
    where
        P: Port<Actor<'id, 'source, 'pils, 'slots, 'out, N>>,
    {
        let times = host.times()?;
        {
            let server = host.server()?;
            bridge
                .check_active(server, actor.epoch_id())
                .map_err(Error::from)?;
            if server.dv_discard_retired(times).map_err(Error::from)? {
                return Ok(Progress::Retired);
            }
            if self
                .waiting
                .as_ref()
                .is_some_and(|i| !bridge.intent_live(server, i))
            {
                self.waiting = None;
            }
            if self.waiting.is_none() {
                self.waiting = bridge.prepare_virtual(server, actor)?;
            }
        }
        let Some(original) = self.waiting.as_ref() else {
            return Ok(Progress::Idle);
        };
        if !original.output_ready(actor)? {
            // Availability changes only when the Actor advances; the caller
            // may continue polling other lanes without spending a stamp.
            return Ok(Progress::Idle);
        }
        let budget = original.budget();
        if budget.check_native().is_err() {
            self.waiting = None;
            return Ok(Progress::Idle);
        }
        let Some(stamp) = host.take_stamp(actor, budget)? else {
            return Ok(Progress::WaitingForRange);
        };
        let original = self.waiting.take().ok_or(Error::from(Fault::Stale))?;
        let result = match bridge.send_virtual(host.server()?, actor, original, stamp, entropy) {
            // The Engine owns the original staged packet until the next
            // retirement pass. Nothing entered the Actor on this path.
            Err(Error {
                cause: Cause::Protocol(Fault::Deadline),
                cleanup: None,
            }) => return Ok(Progress::Idle),
            result => result?,
        };
        Ok(match result {
            SendVirtual::Submitted(id) => Progress::Submitted(id),
            SendVirtual::Deferred(original) => Progress::Refused(original),
        })
    }
}
