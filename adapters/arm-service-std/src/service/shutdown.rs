//! Monotonic TERM and KILL/reap bounds for standalone ARM.
use super::Failure;
use std::{future::Future, pin::Pin, task::Context, time::Duration};
use tokio::time::{Instant, Sleep};

pub(super) struct Grace {
    term: Duration,
    total: Duration,
}

impl Grace {
    pub(super) fn new(term: Duration, reap: Duration) -> Result<Self, Failure> {
        let total = term
            .checked_add(reap)
            .ok_or("ARM combined cleanup bound overflow")?;
        let grace = Self { term, total };
        grace.targets(Instant::now())?;
        Ok(grace)
    }

    fn targets(&self, started: Instant) -> Result<Targets, Failure> {
        let reap = started
            .checked_add(self.total)
            .ok_or("ARM cleanup deadline overflow")?;
        let term = started
            .checked_add(self.term)
            .ok_or("ARM TERM deadline overflow")?;
        Ok(Targets { term, reap })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Targets {
    pub(super) term: Instant,
    pub(super) reap: Instant,
}

enum Stage {
    Term,
    Reap,
}

struct Active {
    targets: Targets,
    stage: Stage,
    alarm: Option<Pin<Box<Sleep>>>,
}

pub(super) struct Shutdown {
    grace: Grace,
    active: Option<Active>,
}

impl Shutdown {
    pub(super) const fn new(grace: Grace) -> Self {
        Self {
            grace,
            active: None,
        }
    }

    pub(super) const fn started(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn start(&mut self, now: Instant) -> Result<Targets, Failure> {
        if let Some(active) = &self.active {
            return Ok(active.targets);
        }
        let targets = self.grace.targets(now)?;
        self.active = Some(Active {
            targets,
            stage: Stage::Term,
            alarm: None,
        });
        Ok(targets)
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        kill: impl FnOnce(),
    ) -> Result<(), Failure> {
        let Some(active) = &mut self.active else {
            return Ok(());
        };
        if matches!(active.stage, Stage::Term) {
            if !active.expired(cx, active.targets.term) {
                return Ok(());
            }
            kill();
            active.stage = Stage::Reap;
            if let Some(alarm) = &mut active.alarm {
                alarm.as_mut().reset(active.targets.reap);
            }
        }
        if active.expired(cx, active.targets.reap) {
            Err("ARM original KILL/reap grace elapsed".into())
        } else {
            Ok(())
        }
    }
}

impl Active {
    fn expired(&mut self, cx: &mut Context<'_>, target: Instant) -> bool {
        Instant::now() >= target
            || self
                .alarm
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)))
                .as_mut()
                .poll(cx)
                .is_ready()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_stop_preserves_both_deadlines() -> Result<(), Failure> {
        let term = Duration::from_secs(2);
        let reap = Duration::from_secs(3);
        let started = Instant::now();
        let mut shutdown = Shutdown::new(Grace::new(term, reap)?);
        let first = shutdown.start(started)?;
        let repeated = shutdown.start(started + term + reap)?;
        if first.term != started + term || first.reap != started + term + reap || repeated != first
        {
            return Err("repeated ARM shutdown moved its original TERM/reap deadlines".into());
        }
        Ok(())
    }
}
