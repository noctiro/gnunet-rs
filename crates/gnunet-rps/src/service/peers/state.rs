use super::super::{Completion, EffectId, GroupId, Peer, Stage};
use core::num::NonZeroU64;
use gnunet_types::Error;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::service) enum Seed {
    None,
    Waiting,
    Observed,
}

#[derive(Clone, Copy)]
enum Receipt {
    Queued(NonZeroU64),
    Written,
}

#[derive(Clone, Copy)]
struct Pull {
    until: NonZeroU64,
    receipt: Receipt,
}

impl Pull {
    const fn queued(serial: NonZeroU64, until: NonZeroU64) -> Self {
        Self {
            until,
            receipt: Receipt::Queued(serial),
        }
    }
}

#[derive(Clone, Copy)]
enum Timing {
    Offline,
    Probing(NonZeroU64),
    // The initial probe and its PULL are staged together with one deadline.
    ProbingWithPull(Pull),
    Online,
    OnlineWithPull(Pull),
}

#[derive(Clone, Copy)]
pub(in crate::service) struct PeerState {
    pub(in crate::service) seed: Seed,
    pub(in crate::service) pull_discovered: bool,
    timing: Timing,
}

impl PeerState {
    pub(in crate::service) const fn new() -> Self {
        Self {
            seed: Seed::None,
            pull_discovered: false,
            timing: Timing::Offline,
        }
    }

    pub(in crate::service) const fn is_online(&self) -> bool {
        matches!(self.timing, Timing::Online | Timing::OnlineWithPull(_))
    }

    pub(in crate::service) const fn needs_qualification(&self) -> bool {
        !self.is_online() || self.pull_discovered || matches!(self.seed, Seed::Waiting)
    }

    pub(in crate::service) fn qualify(&mut self) {
        self.timing = match self.timing {
            Timing::ProbingWithPull(pull) | Timing::OnlineWithPull(pull) => {
                Timing::OnlineWithPull(pull)
            }
            _ => Timing::Online,
        };
    }

    pub(in crate::service) const fn needs_probe(&self) -> bool {
        matches!(self.timing, Timing::Offline)
    }

    pub(in crate::service) fn request_seed(&mut self) {
        if self.seed == Seed::None {
            self.seed = Seed::Waiting;
        }
    }

    pub(in crate::service) fn start_probe<'i>(
        &mut self,
        group: GroupId<'i>,
        peer: Peer,
        now: u64,
        timeout: u64,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        if self.needs_probe() {
            let until = Self::deadline_after(now, timeout)?;
            let serial = stage.probe(group, peer)?;
            self.timing = Timing::ProbingWithPull(Pull::queued(serial, until));
        }
        Ok(())
    }

    pub(in crate::service) fn deadline_after(now: u64, timeout: u64) -> Result<NonZeroU64, Error> {
        now.checked_add(timeout)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)
    }

    pub(in crate::service) const fn can_pull(&self) -> bool {
        matches!(self.timing, Timing::Online)
    }

    pub(in crate::service) fn queue_pull(&mut self, serial: NonZeroU64, until: NonZeroU64) {
        debug_assert!(self.can_pull());
        self.timing = Timing::OnlineWithPull(Pull::queued(serial, until));
    }

    pub(in crate::service) const fn awaits_reply(&self) -> bool {
        matches!(
            self.timing,
            Timing::ProbingWithPull(pull) | Timing::OnlineWithPull(pull)
                if matches!(pull.receipt, Receipt::Written)
        )
    }

    pub(in crate::service) fn consume_reply(&mut self) {
        self.timing = match self.timing {
            Timing::ProbingWithPull(pull) => Timing::Probing(pull.until),
            Timing::OnlineWithPull(_) => Timing::Online,
            timing => timing,
        };
    }

    pub(super) fn finish_pull(&mut self, id: EffectId<'_>, completion: Completion) {
        // The service already matched the branded effect and original group.
        // Its serial still has to match this row's currently queued request.
        if let Timing::ProbingWithPull(pull) | Timing::OnlineWithPull(pull) = &mut self.timing
            && let Receipt::Queued(serial) = pull.receipt
            && serial == id.serial
        {
            match completion {
                Completion::Written => pull.receipt = Receipt::Written,
                Completion::Unsent(_) | Completion::Lost(_) => self.consume_reply(),
            }
        }
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        match self.timing {
            Timing::Offline | Timing::Online => None,
            Timing::Probing(until) => Some(until.get()),
            Timing::ProbingWithPull(pull) | Timing::OnlineWithPull(pull) => Some(pull.until.get()),
        }
    }
}
