//! Select and prepare one original channel output without consuming it on refusal.

use super::{Action, Attempt, ChannelOwner, Emission, Pending, Phase, Prepared, SendState};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::{MessageHeader, cadet_peer::ChannelMessage};

/// A due channel message borrowed from its owner until admission or refusal.
/// Releasing this borrow without admission leaves the attempt and retry due.
pub struct NextOutput<'owner, 'id, 'slots, 'bytes> {
    owner: &'owner mut ChannelOwner<'id, 'slots, 'bytes>,
    pending: Pending<'id>,
    header: MessageHeader,
}
impl<'id> NextOutput<'_, 'id, '_, '_> {
    /// Exact wire length and type, available before allocating or encoding.
    #[must_use]
    pub const fn header(&self) -> MessageHeader {
        self.header
    }
    /// Settle a deliberate loss before encryption or physical exposure.
    pub fn discard_for_diagnostic(self) -> Result<(), Error> {
        let now = self.owner.last_now;
        let attempt = self.owner.install_attempt(self.pending);
        self.owner.settle(attempt, Emission::Dropped, now)?;
        Ok(())
    }
    #[cfg(feature = "peer-engine")]
    pub(crate) const fn address(&self) -> super::Address {
        self.owner.address()
    }
    #[cfg(feature = "peer-engine")]
    pub(crate) const fn time(&self) -> MonoInstant {
        self.owner.last_now
    }
    pub(crate) fn message(&self) -> ChannelMessage<'_> {
        self.owner.message(self.pending.attempt.action)
    }
    pub(crate) fn admit(self) -> Attempt<'id> {
        self.owner.install_attempt(self.pending)
    }
}
impl<'id, 'slots, 'bytes> ChannelOwner<'id, 'slots, 'bytes> {
    /// Borrow one due control or reliable DATA frame without consuming an attempt.
    pub fn next_output(
        &mut self,
        now: MonoInstant,
    ) -> Result<Option<NextOutput<'_, 'id, 'slots, 'bytes>>, Error> {
        self.time(now)?;
        if self.pending.is_some() {
            return Err(Error::WouldBlock);
        }
        let Some(action) = self.due_action(now) else {
            return Ok(None);
        };
        let header = self.message(action).header()?;
        let pending = Pending {
            attempt: Attempt {
                scope: self.scope,
                serial: self.attempt_serial.checked_add(1).ok_or(Error::Overflow)?,
                action,
            },
            exposed: false,
            ack_revision: self.ack_revision,
        };
        Ok(Some(NextOutput {
            owner: self,
            pending,
            header,
        }))
    }
    /// Encode one due packet for an external tunnel port using caller storage.
    pub fn prepare_next<'output>(
        &mut self,
        now: MonoInstant,
        output: &'output mut [u8],
    ) -> Result<Option<Prepared<'id, 'output>>, Error> {
        let Some(next) = self.next_output(now)? else {
            return Ok(None);
        };
        let length = next.message().encode(output)?;
        Ok(Some(Prepared {
            attempt: next.admit(),
            bytes: &output[..length],
        }))
    }
    fn due_action(&self, now: MonoInstant) -> Option<Action<'id>> {
        if self.destroy_due {
            Some(Action::Destroy)
        } else if self.open_ack_due && self.phase == Phase::Ready {
            Some(Action::OpenAck)
        } else if self.ack_due() {
            let (mid, futures) = self.ack();
            Some(Action::Ack { mid, futures })
        } else if (self.phase == Phase::Opening || self.reopening) && now >= self.open_retry {
            Some(Action::Open)
        } else if self.phase == Phase::Ready && !self.reopening {
            self.sends
                .iter()
                .enumerate()
                .filter_map(|(slot, buffer)| {
                    buffer
                        .record
                        .filter(|record| {
                            record.state == SendState::Outstanding && record.retry_at <= now
                        })
                        .map(|record| (slot, record))
                })
                .min_by_key(|(_, record)| (record.retry_at, record.serial))
                .map(|(slot, record)| Action::Data(self.send_id(slot, record)))
        } else {
            None
        }
    }
    fn message(&self, action: Action<'id>) -> ChannelMessage<'_> {
        let channel = self.scope.channel;
        match action {
            Action::Destroy => ChannelMessage::Destroy {
                reserved: 0,
                channel,
            },
            Action::OpenAck => ChannelMessage::OpenAck {
                reserved: 0,
                channel,
                port: self.address.port,
            },
            Action::Ack { mid, futures } => ChannelMessage::DataAck {
                channel,
                futures,
                mid,
            },
            Action::Open => ChannelMessage::open(self.challenge, channel),
            Action::Data(send) => ChannelMessage::Data {
                mid: send.mid,
                channel,
                // This action comes from the owner's live send table. Only
                // NextOutput holds it for encoding, with exclusive owner access.
                payload: self.sends[send.slot].bytes.as_slice(),
            },
        }
    }
    fn install_attempt(&mut self, pending: Pending<'id>) -> Attempt<'id> {
        self.attempt_serial = pending.attempt.serial;
        self.pending = Some(pending);
        pending.attempt
    }
    fn ack_due(&self) -> bool {
        self.ack_revision != self.ack_finished
            && matches!(self.phase, Phase::Ready | Phase::Opening)
    }
    /// Next due retry/control time, using only caller's canonical monotonic time.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.pending.is_some() {
            return None;
        }
        if self.destroy_due || (self.open_ack_due && self.phase == Phase::Ready) || self.ack_due() {
            return Some(self.last_now);
        }
        if self.reopening {
            return Some(self.open_retry);
        }
        match self.phase {
            Phase::Opening => Some(self.open_retry),
            Phase::Ready => self
                .sends
                .iter()
                .filter_map(|slot| {
                    slot.record
                        .filter(|record| record.state == SendState::Outstanding)
                        .map(|record| record.retry_at)
                })
                .min(),
            Phase::Closing | Phase::Closed => None,
        }
    }
}
