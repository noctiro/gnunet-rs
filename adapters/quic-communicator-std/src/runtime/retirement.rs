//! Exact per-connection driver, SEND, callback and frame-loan retirement.
use super::{
    AdmissionCredit, Event, Fault, Instant, MonoInstant, PackedSlot, Protocol, Request, Runtime,
    capture_send, ipc, queue,
};

impl<'id, 'pils, 'pool, 'slots, 'buf> Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    pub(super) fn retire_row(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let bound = self.deadline(self.limits.close_grace)?;
        if self.rows.get(slot).ok_or(Protocol::Stale)?.is_closing() {
            return Ok(false);
        }
        self.rows.cancel_publication(slot)?;
        let change = self.rows.get_mut(slot).ok_or(Protocol::Stale)?;
        let row = &mut *change.row;
        // Late polling cannot turn an expired original operation into a fresh
        // close allowance. Driver/socket teardown remains original-source work.
        let mut anchor = Instant::now().min(row.hard).min(row.idle);
        if let Some(t) = row.input {
            anchor = anchor.min(t)
        }
        if let Some(s) = &row.send {
            anchor = anchor.min(s.hard)
        }
        let retire = anchor
            .checked_add(self.limits.close_grace)
            .ok_or(Protocol::Overflow)?
            .min(self.hard);
        row.begin_close(Some(retire));
        row.input = None;
        let link = row.link().and_then(|slot| self.links.get_mut(slot));
        capture_send(row, link.as_deref())?;
        if let Some(send) = &mut row.send {
            send.retire_queued();
        }
        if let Some(link) = link {
            link.close()
        }
        if row.send.as_ref().is_some_and(|send| send.orphaned) {
            row.send = None;
        }
        if let Some(send) = &mut row.send
            && !send.result_queued
        {
            send.status = -1;
            send.retiring = true;
            send.hard = send
                .hard
                .checked_add(self.limits.close_grace)
                .ok_or(Protocol::Overflow)?
                .min(bound)
                .min(self.hard)
        }
        if row
            .send
            .as_ref()
            .is_some_and(|s| s.result_written && !s.credit_queued)
        {
            let send = row.send.take().ok_or(Protocol::Stale)?;
            self.sends_retired += 1;
            observe(Event::SendRetired {
                epoch: self.epoch,
                queue: send.queue,
                message_id: send.mid,
                accepted: send.accepted,
                total: send.total,
                result_written: true,
                result_bytes: send.result_bytes,
                unknown: send.unknown,
            });
        }
        self.endpoint
            .as_mut()
            .ok_or(Protocol::Closed)?
            .retire_driver_at(&row.driver, retire)?;
        observe(Event::QueueRetired {
            epoch: self.epoch,
            queue: row.id(),
        });
        Ok(true)
    }
    pub(super) fn maintenance(
        &mut self,
        now: Instant,
        mono: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let mut progress = false;
        if now >= self.rows.deadline() {
            let mut position = 0;
            // Removal moves an unvisited row to the current packed position.
            while let Some((slot, _)) = self.rows.at(position) {
                progress |= self.maintain_row(slot, now, mono, observe)?;
                if self.rows.get(slot).is_some() {
                    position += 1;
                }
            }
            self.rows.refresh_deadline();
        } else {
            let mut offset = 0;
            while let Some(slot) = self.rows.maintenance_from(offset) {
                offset = slot.after();
                progress |= self.maintain_row(slot, now, mono, observe)?;
            }
        }
        Ok(progress)
    }

    fn maintain_row(
        &mut self,
        slot: PackedSlot,
        now: Instant,
        mono: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let mut progress = false;
        let row = self.rows.get(slot).ok_or(Protocol::Stale)?;
        if row.incoming().is_some_and(|d| now >= d.hard) {
            return Err(Protocol::Deadline.into());
        }
        if !row.needs_maintenance() && now < row.open_bound() {
            return Ok(false);
        }
        // Retire the exact original driver before enforcing its row's
        // cleanup deadline. Maintenance runs before the backend poll, so an
        // expired driver must not require another backend turn to stop.
        if row.is_closing() {
            let retired = self.driver_retired(slot, now)?;
            let row = self.rows.get(slot).ok_or(Protocol::Stale)?;
            if retired && row.send.is_none() && row.incoming().is_none() && row.down_written {
                self.reap_row(slot, observe)?;
                return Ok(true);
            }
            // Remaining callback/output debt cannot be acknowledged or
            // erased merely because the original native driver stopped.
            if row.retire_deadline().is_some_and(|t| now >= t) {
                return Err(Protocol::Deadline.into());
            }
        }
        let row = self.rows.get(slot).ok_or(Protocol::Stale)?;
        if row
            .send
            .as_ref()
            .is_some_and(|s| !s.orphaned && now >= s.hard && (s.retiring || s.result_queued))
        {
            return Err(Protocol::Deadline.into());
        }
        if !row.is_closing()
            && (now >= row.open_bound() || row.send.as_ref().is_some_and(|s| now >= s.hard))
        {
            progress |= self.retire_row(slot, observe)?
        }
        // Native stream pressure belongs to this original SEND, never to
        // the shared MQ cursor or unrelated queues' FC callbacks.
        if !self.rows.get(slot).ok_or(Protocol::Stale)?.is_closing() {
            match self.submit_queued(slot, mono) {
                Ok(submitted) => progress |= submitted,
                Err(error) => {
                    observe(Event::Rejected(error));
                    progress |= self.retire_row(slot, observe)?;
                }
            }
        }
        let change = self.rows.get_mut(slot).ok_or(Protocol::Stale)?;
        let row = &mut *change.row;
        let id = row.id();
        let closing = row.is_closing();
        if row
            .send
            .as_ref()
            .is_some_and(|send| send.orphaned && send.accepted == send.total)
        {
            let send = row.send.as_ref().ok_or(Protocol::Stale)?;
            if !send.result_written {
                self.links
                    .get_mut(row.link().ok_or(Protocol::Stale)?)
                    .ok_or(Protocol::Stale)?
                    .take_accepted(send.id)?;
            }
            row.send = None;
            row.request_application();
            progress = true;
        }
        let peer = row.peer();
        if let Some(send) = &mut row.send {
            if send.orphaned {
                return Ok(progress);
            }
            if !send.result_queued && (send.accepted == send.total || closing) {
                let result = Request::Sent {
                    message_id: send.mid,
                    queue: id,
                    peer: peer.ok_or(Protocol::Stale)?,
                    status: send.status,
                };
                if self.ipc.room_request(result)? {
                    self.ipc
                        .enqueue(result, ipc::Role::Sent(id, send.mid), send.hard)?;
                    send.result_queued = true;
                    progress = true
                }
            }
            if send.result_written && !send.credit_queued && !closing {
                let hard = send.hard;
                let update = Request::QueueUpdate(queue(row, 1)?);
                if self.ipc.room_request(update)? {
                    self.ipc.enqueue(update, ipc::Role::Credit(id), hard)?;
                    // Borrow ends before mutating the same original send row.
                    row.send.as_mut().ok_or(Protocol::Stale)?.credit_queued = true;
                    progress = true;
                }
            }
        }
        if !closing
            && row.admission == AdmissionCredit::Withheld
            && row.send.is_none()
            && row.queue_written
        {
            let update = Request::QueueUpdate(queue(row, 1)?);
            if self.ipc.room_request(update)? {
                self.ipc
                    .enqueue(update, ipc::Role::Available(id), self.hard)?;
                row.admission = AdmissionCredit::Available;
                progress = true;
            }
        }
        if closing && !row.down {
            if !row.advertised {
                row.down = true;
                row.down_written = true
            } else {
                let down = Request::QueueDown(id, row.peer().ok_or(Protocol::Stale)?);
                if self.ipc.room_request(down)? {
                    self.ipc.enqueue(down, ipc::Role::Down(id), self.hard)?;
                    row.down = true;
                    row.down_written = false;
                    progress = true
                }
            }
        }
        let removable = closing
            && row.send.is_none()
            && row.incoming().is_none()
            && row.down_written
            && self
                .endpoint
                .as_ref()
                .ok_or(Protocol::Closed)?
                .driver_done(&row.driver)?;
        if removable {
            drop(change);
            self.reap_row(slot, observe)?;
            progress = true;
        }
        Ok(progress)
    }
    pub(super) fn reap_row(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let row = self.rows.get(slot).ok_or(Protocol::Stale)?;
        let forced = self
            .endpoint
            .as_ref()
            .ok_or(Protocol::Closed)?
            .driver_was_canceled(&row.driver)?;
        self.endpoint
            .as_mut()
            .ok_or(Protocol::Closed)?
            .release_driver(&row.driver)?;
        let row = self.rows.remove(slot).ok_or(Protocol::Stale)?;
        let id = row.id();
        if let Some(link) = row.link() {
            self.links.recycle(link)?;
        }
        self.rows.reclaim();
        observe(Event::DriverRetired {
            epoch: self.epoch,
            queue: id,
            forced,
        });
        Ok(forced)
    }
    pub(super) fn driver_retired(&mut self, slot: PackedSlot, now: Instant) -> Result<bool, Fault> {
        let row = self.rows.get(slot).ok_or(Protocol::Stale)?;
        let endpoint = self.endpoint.as_mut().ok_or(Protocol::Closed)?;
        if endpoint.driver_done(&row.driver)? {
            return Ok(true);
        }
        if row.retire_deadline().is_some_and(|until| now >= until) {
            endpoint.cancel_driver(&row.driver)?;
            return Ok(endpoint.driver_done(&row.driver)?);
        }
        Ok(false)
    }
}
