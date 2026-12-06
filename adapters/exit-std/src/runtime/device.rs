//! Actual verified TUN whole-packet ownership, never partial-suffix replay.
use super::*;
impl<'cfg, 'id, 'slots, E: Entropy> Driver<'cfg, 'id, 'slots, E> {
    /// On an observer failure, distinguish actual physical-interface loss from
    /// a live interface with invalid configuration before selecting recovery.
    /// Complete native-table errors remain errors; no route absence is assumed.
    #[cfg(windows)]
    pub fn retire_missing_wintun(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let loss = match self.tun.as_mut() {
            Some(PacketSource::Native(io)) => io.retire_missing_wintun()?,
            None => None,
        };
        if let Some(loss) = loss {
            self.tun_loss(loss, observe)?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Offer recovery after an original managed FreeBSD interface disappears.
    /// The old checkpoint and route observations remain independently owned.
    #[cfg(target_os = "freebsd")]
    pub fn retire_missing_freebsd(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if let Some(PacketSource::Native(io)) = self.tun.as_mut()
            && let Some(loss) = io.retire_missing_freebsd()?
        {
            self.tun_loss(loss, observe)?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Attach an explicitly prepared replacement after the original TUN loss.
    /// The caller verifies its addresses/routes/DAD before admission. Original
    /// CADET owners, DNS jobs, flow deadlines and old-flow cleanup stay intact;
    /// no old packet or administrative operation is replayed. A helper's old
    /// child must be actually retired before another packet source is admitted.
    #[expect(
        clippy::result_large_err,
        reason = "Refusal returns the original linear packet source without another cleanup allocation"
    )]
    pub fn replace_tun(&mut self, source: PacketSource) -> Result<(), TunReplacementFailure> {
        if self.stopping || self.stopped {
            return Err(TunReplacementFailure {
                source,
                error: Fault::Closed.into(),
            });
        }
        #[cfg(all(target_os = "linux", feature = "helper-process"))]
        if self.retiring_helper.is_some() {
            return Err(TunReplacementFailure {
                source,
                error: Fault::Conflict.into(),
            });
        }
        if self.tun.is_some()
            || self.core_tun.is_some()
            || self.tun_epoch.is_some()
            || self.tun_pending.is_some()
            || self.tun_held.is_some()
            || self.tun_input.is_some()
        {
            return Err(TunReplacementFailure {
                source,
                error: Fault::Conflict.into(),
            });
        }
        let epoch = source.epoch();
        if !epoch.current() {
            return Err(TunReplacementFailure {
                source,
                error: Fault::Stale.into(),
            });
        }
        let core = match self.engine.tun_attached(source.write_headroom()) {
            Ok(core) => core,
            Err(error) => {
                return Err(TunReplacementFailure {
                    source,
                    error: error.into(),
                });
            }
        };
        self.tun = Some(source);
        self.tun_epoch = Some(epoch);
        self.core_tun = Some(core);
        for port in &mut self.ports {
            if port.binding.target != Target::Dns {
                port.disabled = false;
            }
        }
        Ok(())
    }
    pub(super) fn cancel_flow_tun(
        &mut self,
        flow: &Flow,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        if self.tun_held.as_ref().is_some_and(|p| p.flow == *flow) {
            let p = self.tun_held.take().ok_or(Fault::Stale)?;
            if let Some(tun) = &self.core_tun {
                self.engine.tun_unsent(tun, &p.write, Fault::Cancelled)?;
            }
        }
        if self.tun_pending.as_ref().is_some_and(|p| p.flow == *flow) {
            let native = self
                .tun_pending
                .as_ref()
                .ok_or(Fault::Stale)?
                .native
                .clone();
            let event = self.tun.as_mut().ok_or(Fault::Stale)?.cancel(&native)?;
            self.tun_write(event, observe)?;
        }
        Ok(())
    }
    fn queue_tun(&mut self, now: MonoInstant) -> Result<bool, Error> {
        if self.tun_pending.is_some() || self.tun.is_none() {
            return Ok(false);
        }
        if self.tun_held.is_none()
            && let Some(out) = self.engine.tun_output()
        {
            let flow = out.flow;
            let write = out.write;
            let expires = out.expires;
            match self.until(now, expires, Some(self.limits.io_grace)) {
                Ok(until) => self.tun_held = Some(Held { flow, write, until }),
                Err(e) => {
                    if let Some(tun) = &self.core_tun {
                        self.engine.tun_unsent(tun, &write, e)?;
                    }
                    return Ok(true);
                }
            }
        }
        let Some(held) = &self.tun_held else {
            return Ok(false);
        };
        let tun = self.core_tun.as_ref().ok_or(Fault::Stale)?;
        let io = self.tun.as_mut().ok_or(Fault::Stale)?;
        match self.engine.submit_tun(tun, &held.write, |input| {
            io.queue(input, held.until).map_err(Error::from)
        }) {
            Ok(native) => {
                let held = self.tun_held.take().ok_or(Fault::Stale)?;
                self.tun_pending = Some(TunPending {
                    native,
                    write: held.write,
                    flow: held.flow,
                });
                Ok(true)
            }
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(Error::Io(e)) => {
                let cause = if e.kind() == io::ErrorKind::TimedOut {
                    Fault::Deadline
                } else {
                    Fault::Io
                };
                let held = self.tun_held.take().ok_or(Fault::Stale)?;
                self.engine.tun_unsent(tun, &held.write, cause)?;
                Err(e.into())
            }
            Err(e) => Err(e),
        }
    }
    pub(super) fn tun_loss(
        &mut self,
        loss: tun::Loss,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let mut failure = None;
        if self.tun_epoch.as_ref() != Some(&loss.epoch) {
            failure = Some(Fault::Stale.into());
        }
        let pending = self.tun_pending.take();
        if loss
            .pending
            .as_ref()
            .is_some_and(|id| pending.as_ref().is_none_or(|p| &p.native != id))
            && failure.is_none()
        {
            failure = Some(Fault::Stale.into());
        }
        let uncertain = matches!(&loss.cause, tun::LossCause::ShortWrite { .. })
            || loss
                .pending
                .as_ref()
                .is_some_and(|id| id.helper_accepted_prefix() > 0);
        if let Some(tun) = self.core_tun.take() {
            let unknown = if uncertain {
                pending.as_ref().map(|p| &p.write)
            } else {
                None
            };
            if let Err(e) = self.engine.tun_lost(&tun, unknown)
                && failure.is_none()
            {
                failure = Some(e.into())
            }
        }
        let original = self.tun.take();
        #[cfg(all(target_os = "linux", feature = "helper-process"))]
        if let Some(PacketSource::Helper(helper)) = original {
            self.retiring_helper = Some(helper);
        }
        #[cfg(not(all(target_os = "linux", feature = "helper-process")))]
        drop(original);
        self.tun_epoch = None;
        self.tun_held = None;
        self.tun_input = None;
        for p in &mut self.ports {
            if p.binding.target != Target::Dns {
                p.disabled = true;
            }
        }
        if let Some(e) = &loss.close_error
            && failure.is_none()
        {
            failure = Some(io::Error::new(e.kind(), e.to_string()).into())
        }
        observe(Event::TunLost(loss));
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    pub(super) fn tun_write(
        &mut self,
        event: tun::WriteEvent,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        match event {
            tun::WriteEvent::Written { write, .. } => {
                let p = self.tun_pending.take().ok_or(Fault::Stale)?;
                if p.native != write {
                    return Err(Fault::Stale.into());
                }
                let tun = self.core_tun.as_ref().ok_or(Fault::Stale)?;
                self.engine.tun_written(tun, &p.write)?;
                if self.tun.as_ref().is_some_and(PacketSource::is_helper) {
                    self.report.helper_submitted = self.report.helper_submitted.saturating_add(1);
                } else {
                    self.report.tun_written = self.report.tun_written.saturating_add(1);
                }
                Ok(true)
            }
            tun::WriteEvent::Unsent { write, reason } => {
                let p = self.tun_pending.take().ok_or(Fault::Stale)?;
                if p.native != write {
                    return Err(Fault::Stale.into());
                }
                if let Some(tun) = &self.core_tun {
                    self.engine.tun_unsent(
                        tun,
                        &p.write,
                        match reason {
                            tun::Unsent::Cancelled => Fault::Cancelled,
                            tun::Unsent::Deadline => Fault::Deadline,
                        },
                    )?;
                }
                Ok(true)
            }
            tun::WriteEvent::Lost(loss) => {
                self.tun_loss(loss, observe)?;
                Ok(true)
            }
            tun::WriteEvent::Idle | tun::WriteEvent::Closed | tun::WriteEvent::WaitDeadline => {
                Ok(false)
            }
        }
    }
    pub(super) fn poll_tun(
        &mut self,
        cx: &mut Context<'_>,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.tun.is_none() {
            return Poll::Pending;
        }
        if self.queue_tun(now)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.tun_pending.is_some()
            && let Poll::Ready(event) = self.tun.as_mut().ok_or(Fault::Stale)?.poll_write(cx)
            && self.tun_write(event, observe)?
        {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if let Some(input) = &self.tun_input {
            if self.tun_epoch.as_ref() != Some(input.packet.epoch()) {
                return Poll::Ready(Err(Fault::Stale.into()));
            }
            let token = self.core_tun.as_ref().ok_or(Fault::Stale)?;
            let result = self.engine.from_tun(token, input.packet.bytes(), now);
            match result {
                Ok(_) => {
                    self.tun_input = None;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Err(Fault::WouldBlock) => return Poll::Pending,
                Err(e) => {
                    self.tun_input = None;
                    observe(Event::TunDropped(e));
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        match self.tun.as_mut().ok_or(Fault::Stale)?.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(tun::ReadEvent::Packet(packet)) => {
                if self.tun_epoch.as_ref() != Some(packet.epoch()) {
                    return Poll::Ready(Err(Fault::Stale.into()));
                }
                if self.tun.as_ref().is_some_and(PacketSource::is_helper) {
                    self.report.helper_received = self.report.helper_received.saturating_add(1);
                } else {
                    self.report.tun_read = self.report.tun_read.saturating_add(1);
                }
                self.tun_input = Some(TunInput {
                    packet,
                    until: Instant::now()
                        .checked_add(self.limits.tun_input)
                        .ok_or(Fault::Overflow)?,
                });
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(tun::ReadEvent::Lost(loss)) => {
                self.tun_loss(loss, observe)?;
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(tun::ReadEvent::WriteExpired(write)) => {
                self.tun_write(
                    tun::WriteEvent::Unsent {
                        write,
                        reason: tun::Unsent::Deadline,
                    },
                    observe,
                )?;
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(tun::ReadEvent::Rejected(_)) => {
                observe(Event::TunDropped(Fault::Malformed));
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(tun::ReadEvent::Closed | tun::ReadEvent::WaitDeadline) => Poll::Pending,
        }
    }
}
