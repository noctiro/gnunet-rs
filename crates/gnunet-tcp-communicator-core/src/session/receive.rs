//! Synchronous consumption and settlement of the original TCP BOX.

use super::{Kind, ResultKind, Session, Ticket, completions::SlotId, wire};
use gnunet_crypto::EddsaPublicKey;
use gnunet_types::Error;

/// What the local TRANSPORT owner did with one authenticated BOX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// The original message was consumed within the call.
    Consumed,
    /// The local engine discarded this message.
    Dropped,
    /// The local engine has no receiving owner.
    Unavailable,
}

impl From<Delivery> for ResultKind {
    fn from(delivery: Delivery) -> Self {
        match delivery {
            Delivery::Consumed => Self::Consumed,
            Delivery::Dropped => Self::Dropped,
            Delivery::Unavailable => Self::Unavailable,
        }
    }
}

impl Session<'_> {
    pub(crate) fn consume_receive(
        &mut self,
        ticket: Ticket<'_>,
        consume: impl FnOnce(EddsaPublicKey, &mut [u8]) -> Result<Delivery, Error>,
    ) -> Result<(), Error> {
        if !self.original(ticket) || self.leased != Some(ticket) {
            return Err(Error::Stale);
        }
        let Kind::Receive(slot) = ticket.kind else {
            return Err(Error::InvalidInput);
        };
        let mut loan = ReceiveLoan {
            session: self,
            original: Some((slot, ticket.serial)),
        };
        let outcome = (|| {
            let peer = loan.session.target.ok_or(Error::NotReady)?;
            let receiver = loan.session.incoming.as_mut().ok_or(Error::NotReady)?;
            consume(peer, receiver.verified_box_mut()?)
        })();
        loan.settle(
            outcome
                .as_ref()
                .copied()
                .map_or(ResultKind::Failed, ResultKind::from),
        )?;
        outcome.map(|_| ())
    }

    pub(super) fn finish_receive(
        &mut self,
        slot: SlotId,
        serial: u64,
        result: ResultKind,
    ) -> Result<(), Error> {
        self.completions
            .acknowledge(slot, (result == ResultKind::Queued).then_some(serial))?;
        if let Some(receiver) = self.incoming.as_mut() {
            let size = receiver.verified_box_len()?;
            if result == ResultKind::Unavailable {
                self.metrics.core_unavailable(size);
            }
            receiver.release()?;
            self.unverified_size = self.unverified_size.saturating_add(size + wire::BOX_PREFIX);
        }
        self.receive_ready = false;
        Ok(())
    }
}

struct ReceiveLoan<'session, 'storage> {
    session: &'session mut Session<'storage>,
    original: Option<(SlotId, u64)>,
}

impl ReceiveLoan<'_, '_> {
    fn settle(&mut self, result: ResultKind) -> Result<(), Error> {
        let (slot, serial) = self.original.take().ok_or(Error::Stale)?;
        self.session.record_effect_result(result);
        self.session.finish_receive(slot, serial, result)
    }
}

impl Drop for ReceiveLoan<'_, '_> {
    fn drop(&mut self) {
        if self.original.is_some() {
            // The consumer unwound. Retire the loan and its modified bytes
            // before allowing the driver to observe this carrier again.
            let _retired = self.settle(ResultKind::Failed);
            self.session.destroy();
        }
    }
}
