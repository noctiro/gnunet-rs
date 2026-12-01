//! Original connection and frame-loan retirement before selecting fresh authority.
mod owner;
use super::*;
pub(super) use owner::{Change, Owner};

impl<'id, 'pils, 'pool, 'slots, 'buf> Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    pub(super) fn retire_identity(
        &mut self,
        previous: Option<[u8; 32]>,
        next: Option<[u8; 32]>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Fault> {
        let facts = self.ipc.retire_source(|generation, role, bytes| {
            observe(Event::TransportOutputRetired {
                generation,
                kind: role.kind(),
                queue: role.queue(),
                message_id: role.message(),
                flow_id: role.flow(),
                bytes,
            })
        })?;
        self.ipc.set_recovery_bound(self.identity.bounds())?;
        self.attached = false;
        self.register_queued = false;
        self.register_written = false;
        self.ready = false;
        self.rows.discard_publications();
        self.restored = false;
        self.local_advertised = false;
        self.local_address_wire = 0;
        self.local_address_written = false;
        for advert in &mut self.advertisements {
            advert.wire = 0;
            advert.written = false;
        }
        let bound = self
            .deadline(self.limits.close_grace)?
            .min(self.identity.bound().ok_or(Protocol::NotReady)?);
        observe(Event::IdentityRetiring {
            epoch: self.epoch,
            previous,
            next,
            facts,
        });
        let mut position = 0;
        while let Some(mut edit) = self.rows.edit(position) {
            position += 1;
            let row = &mut *edit.row;
            let link = row.link().and_then(|slot| self.links.get_mut(slot));
            capture_send(row, link.as_deref())?;
            if let Some(send) = row.send.take()
                && !send.orphaned
            {
                self.sends_retired += 1;
                observe(Event::SendRetired {
                    epoch: self.epoch,
                    queue: send.queue,
                    message_id: send.mid,
                    accepted: send.accepted,
                    total: send.total,
                    result_written: send.result_written,
                    result_bytes: send.result_bytes,
                    unknown: send.unknown,
                });
            }
            if let Some(incoming) = edit.take_incoming() {
                self.incoming_lost += 1;
                observe(Event::IncomingRetired {
                    generation: facts.generation,
                    flow_id: incoming.id(),
                    written: incoming.written,
                });
            }
            let row = &mut *edit.row;
            let was_closing = row.is_closing();
            row.begin_close(Some(bound));
            if let Some(link) = link {
                link.close();
            }
            if !was_closing {
                observe(Event::QueueRetired {
                    epoch: self.epoch,
                    queue: row.id(),
                });
            }
            row.advertised = false;
            row.down = true;
            row.down_written = true;
            row.input = None;
        }
        self.rows.reclaim();
        for row in self.rows.values() {
            self.endpoint
                .as_mut()
                .ok_or(Protocol::Closed)?
                .retire_driver_at(
                    &row.driver,
                    row.retire_deadline().ok_or(Protocol::Conflict)?,
                )?;
        }
        Ok(())
    }
    pub(super) fn poll_identity_retirement(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        if !self.identity.retiring() {
            return Ok(false);
        }
        let mut progress = false;
        let mut position = 0;
        while let Some((slot, _)) = self.rows.at(position) {
            if self.driver_retired(slot, Instant::now())? {
                let forced = self.reap_row(slot, observe)?;
                self.identity_forced_drivers += usize::from(forced);
                progress = true;
            } else {
                position += 1;
            }
        }
        if self.rows.deadline() <= Instant::now() {
            self.rows.refresh_deadline();
        }
        if self.rows.is_empty() {
            if !self.links.available() {
                return Err(Protocol::Conflict.into());
            }
            if self.identity.can_admit() {
                let _original = self.identity.admit()?;
                self.ipc.resume_source()?;
                progress = true;
            }
        }
        Ok(progress)
    }
}
