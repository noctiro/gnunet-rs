//! Connection-local TRANSPORT requests; desired CORE peers own no MQ receipt.
use gnunet_types::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Change {
    epoch: u64,
    pub peer: [u8; 32],
    pub cancel: bool,
}

enum Reconciliation {
    Scanning(Scan),
    Offered { change: Change, resume: Scan },
    Writing { change: Change, resume: Scan },
    Settled,
}

#[derive(Clone, Copy)]
enum Scan {
    CancelFrom(usize),
    SuggestFrom(usize),
}

impl Scan {
    const START: Self = Self::CancelFrom(0);
}

/// Only metadata for requests admitted to the one actual application MQ.
/// A retired MQ removes its requests itself; its cancels never cross epochs.
pub(super) struct Preferences {
    epoch: Option<u64>,
    last_epoch: u64,
    registered: Vec<[u8; 32]>,
    maximum: usize,
    reconciliation: Reconciliation,
}
impl Preferences {
    pub fn new(maximum: usize) -> Result<Self, Error> {
        let mut registered = Vec::new();
        registered
            .try_reserve_exact(maximum)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            epoch: None,
            last_epoch: 0,
            registered,
            maximum,
            reconciliation: Reconciliation::Settled,
        })
    }
    pub fn attached(&mut self, epoch: u64) -> Result<(), Error> {
        if epoch == 0
            || epoch <= self.last_epoch
            || self.epoch.is_some()
            || !self.registered.is_empty()
            || !matches!(self.reconciliation, Reconciliation::Settled)
        {
            return Err(Error::StaleGeneration);
        }
        self.epoch = Some(epoch);
        self.last_epoch = epoch;
        self.reconciliation = Reconciliation::Scanning(Scan::START);
        Ok(())
    }
    pub fn retired(&mut self, epoch: u64) -> Result<(), Error> {
        if self.epoch.unwrap_or(self.last_epoch) != epoch {
            return Err(Error::StaleGeneration);
        }
        self.epoch = None;
        self.registered.clear();
        self.reconciliation = Reconciliation::Settled;
        Ok(())
    }
    /// Invalidate scan positions after a change to the owning CORE membership.
    pub fn desired_changed(&mut self) {
        if self.epoch.is_none() {
            return;
        }
        match &mut self.reconciliation {
            Reconciliation::Writing { resume, .. } => *resume = Scan::START,
            _ => self.reconciliation = Reconciliation::Scanning(Scan::START),
        }
    }
    /// Compare only when the caller can admit another operation. The desired
    /// set stays current until [`Self::desired_changed`] marks a mutation.
    pub fn next(&mut self, desired: impl Iterator<Item = [u8; 32]> + Clone) -> Option<Change> {
        let epoch = self.epoch?;
        let from = match self.reconciliation {
            Reconciliation::Scanning(Scan::CancelFrom(from)) => {
                // A written cancellation removes its row. Resume at that same index.
                for (index, peer) in self.registered.iter().copied().enumerate().skip(from) {
                    if !desired.clone().any(|current| current == peer) {
                        return Some(self.offer(epoch, peer, true, Scan::CancelFrom(index)));
                    }
                }
                0
            }
            Reconciliation::Scanning(Scan::SuggestFrom(from)) => from,
            Reconciliation::Offered { change, .. } => return Some(change),
            Reconciliation::Writing { .. } | Reconciliation::Settled => return None,
        };
        // Drain old registrations before admitting peers into the same bound.
        if self.registered.len() < self.maximum
            && let Some((index, peer)) = desired
                .enumerate()
                .skip(from)
                .find(|(_, peer)| !self.registered.contains(peer))
        {
            return Some(self.offer(epoch, peer, false, Scan::SuggestFrom(index + 1)));
        }
        self.reconciliation = Reconciliation::Settled;
        None
    }

    fn offer(&mut self, epoch: u64, peer: [u8; 32], cancel: bool, resume: Scan) -> Change {
        let change = Change {
            epoch,
            peer,
            cancel,
        };
        self.reconciliation = Reconciliation::Offered { change, resume };
        change
    }
    /// Called only after the actual original Application admitted this frame.
    /// Retain the registration already during a positive partial write, so a
    /// peer loss cannot discard the debt before that frame settles.
    pub fn admitted(&mut self, change: Change) -> Result<(), Error> {
        let Reconciliation::Offered {
            change: offered,
            resume,
        } = self.reconciliation
        else {
            return Err(Error::StaleGeneration);
        };
        if change != offered {
            return Err(Error::StaleGeneration);
        }
        if !change.cancel {
            self.registered.push(change.peer);
        }
        self.reconciliation = Reconciliation::Writing { change, resume };
        Ok(())
    }
    pub fn written(&mut self, epoch: u64) -> Result<(), Error> {
        if self.epoch != Some(epoch) {
            return Err(Error::StaleGeneration);
        }
        // A normal address hint shares the same Application but is not a peer
        // registration. It cannot create or remove preference ownership.
        if let Reconciliation::Writing { change, resume } = self.reconciliation {
            if change.cancel {
                let index = self
                    .registered
                    .iter()
                    .position(|peer| *peer == change.peer)
                    .ok_or(Error::NotFound)?;
                self.registered.remove(index);
            }
            self.reconciliation = Reconciliation::Scanning(resume);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
