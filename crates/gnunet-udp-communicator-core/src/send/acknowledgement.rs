//! Peer-bound ACK planning before a queue publishes new credit.
use super::{Grant, Sender};
use crate::{PeerId, wire::Ack};
use core::num::NonZeroU32;
use gnunet_types::Error;

enum Change {
    Unknown,
    Unchanged,
    Increase {
        secret: usize,
        allowed: u32,
        delta: NonZeroU32,
    },
}

/// A checked ACK with exclusive access to its original sender.
/// Dropping the plan leaves credit, liveness and the sender's clock unchanged.
#[must_use = "Commit once any required queue effect is ready"]
pub struct PreparedAck<'sender> {
    sender: &'sender mut Sender,
    now: u64,
    change: Change,
}

impl core::fmt::Debug for PreparedAck<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedAck").finish_non_exhaustive()
    }
}

impl PreparedAck<'_> {
    /// The exact new credit, present only when a queue effect is needed.
    #[must_use]
    pub const fn delta(&self) -> Option<NonZeroU32> {
        match self.change {
            Change::Increase { delta, .. } => Some(delta),
            Change::Unchanged | Change::Unknown => None,
        }
    }

    /// Apply the checked ACK. Every matched ACK refreshes liveness.
    #[must_use]
    pub fn commit(self) -> Grant {
        self.sender.last_clock = self.now;
        match self.change {
            Change::Unknown => Grant::Unknown,
            Change::Unchanged => {
                self.sender.last_ack = self.now;
                Grant::Unchanged
            }
            Change::Increase {
                secret,
                allowed,
                delta,
            } => {
                self.sender.last_ack = self.now;
                self.sender.secrets[secret].allowed = allowed;
                Grant::Increased {
                    delta: delta.get(),
                    available: self.sender.available(),
                }
            }
        }
    }
}

impl Sender {
    /// Determine the credit delta without mutating the sender. Callers can
    /// reserve the required queue frame before committing an increase.
    ///
    /// # Errors
    /// A closed sender, a backward clock or a nonmatching peer is refused.
    pub fn prepare_acknowledgement(
        &mut self,
        peer: PeerId,
        ack: Ack,
        now: u64,
    ) -> Result<PreparedAck<'_>, Error> {
        if self.closed {
            return Err(Error::Stale);
        }
        if now < self.last_clock {
            return Err(Error::TimeUncertain);
        }
        if peer != self.peer {
            return Err(Error::Authentication);
        }
        let change = match self
            .secrets
            .iter()
            .enumerate()
            .find(|(_, secret)| secret.cmac == ack.cmac)
        {
            None => Change::Unknown,
            Some((secret, original)) => {
                match NonZeroU32::new(ack.allowed.saturating_sub(original.allowed)) {
                    None => Change::Unchanged,
                    Some(delta) => Change::Increase {
                        secret,
                        allowed: ack.allowed,
                        delta,
                    },
                }
            }
        };
        Ok(PreparedAck {
            sender: self,
            now,
            change,
        })
    }
}
