//! Index native deadlines independently of the logical GNUnet clock.

use super::*;

impl<'id> Server<'id, '_> {
    pub(super) fn timer(&mut self, cx: &mut Context<'_>, wait: Option<Instant>) {
        let at = wait
            .into_iter()
            .chain(self.cadet_deadline())
            .chain(self.channels.input_alarm().map(|(at, _)| at))
            .chain(self.sends.deadline())
            .chain(self.apps.first(0).map(|(at, _)| at))
            .min();
        if let Some(at) = at {
            if self.timer.deadline() != at {
                self.timer.as_mut().reset(at);
            }
            if self.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
    }
    fn cadet_deadline(&self) -> Option<Instant> {
        self.cadet.epoch()?;
        self.read_hard
            .into_iter()
            .chain(self.pending.as_ref().map(|pending| pending.hard))
            .chain(self.ports.first(0).map(|(at, _)| at))
            .chain(self.channels.close_alarm())
            .min()
    }
    pub(super) fn guards(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        let now = Instant::now();
        // Original native alarms/cancellation run before canonical clock waits.
        if let Some((at, slot)) = self.apps.first(0)
            && at <= now
        {
            self.stop_app(slot, CloseCause::Deadline, observe)?;
            return Ok(true);
        }
        self.revoke_due(now)?;
        if self.retire_detached_ports(Fault::Cancelled, observe)? {
            return Ok(true);
        }
        let cancelled = self
            .pending
            .as_ref()
            .is_some_and(|pending| match pending.kind {
                PendingKind::Open(channel) | PendingKind::Send(channel) => self
                    .channel_index(channel)
                    .and_then(|slot| self.channels.get(slot))
                    .is_none_or(|c| c.state.revoked()),
                PendingKind::OpenPort(group) => self
                    .port_for_group(group)
                    .and_then(|slot| self.ports.get(slot))
                    .is_some_and(|port| port.retirement.is_some()),
                PendingKind::Internal
                    if pending.transmit.kind() == cadet::TransmitKind::PortOpen =>
                {
                    // The CADET restore token exposes no port handle. Retire
                    // its original MQ conservatively rather than guess a group
                    // or keep writing a known-canceled group's announcement.
                    self.ports.first(0).is_some()
                }
                _ => false,
            });
        let expired = self.cadet_deadline().is_some_and(|at| now >= at);
        if (cancelled || expired) && self.cadet.epoch().is_some() {
            self.forced_loss = Some(if cancelled {
                Fault::Cancelled
            } else {
                Fault::Deadline
            });
            let lost = self.cadet.reconnect()?;
            self.native_event(lost, observe)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn revoke_due(&mut self, now: Instant) -> Result<(), Error> {
        let hard = now.checked_add(self.limits.retirement_grace);
        self.core
            .visit_retirements(&mut self.retirements, |retirement| {
                let at = hard.ok_or(Fault::Overflow)?;
                match retirement {
                    Retirement::Group(group) => {
                        let slot = self
                            .ports
                            .iter()
                            .find_map(|(slot, port)| (port.group == group).then_some(slot));
                        if let Some(slot) = slot {
                            self.ports
                                .edit(slot, |port| port.revoke(at))
                                .ok_or(Fault::Stale)?;
                        }
                        self.channels.revoke(group, None, at);
                    }
                    Retirement::Peer { group, peer } => {
                        self.channels.revoke(group, Some(&peer), at)
                    }
                }
                Ok::<(), Fault>(())
            })?;
        while let Some((at, slot)) = self.channels.input_alarm()
            && at <= now
        {
            let hard = hard.ok_or(Fault::Overflow)?;
            self.channels
                .edit(slot, |state| state.revoke(hard))
                .ok_or(Fault::Stale)?;
        }
        while let Some(channel) = self.sends.take_due(now) {
            let hard = hard.ok_or(Fault::Overflow)?;
            if let Some(slot) = self.channel_index(channel) {
                self.channels
                    .edit(slot, |state| state.revoke(hard))
                    .ok_or(Fault::Stale)?;
            }
        }
        Ok(())
    }
}
