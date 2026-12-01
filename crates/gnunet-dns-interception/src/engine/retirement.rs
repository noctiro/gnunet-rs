//! Original source/client loss, deadlines and resource retirement.
use super::{Client, Delivery, Effect, Error, OutputPhase, Owner, Phase, Request, Source};
impl<'id, const C: usize, const R: usize> Owner<'id, '_, C, R> {
    /// Actual physical client owner stopped: clear only original callback effects
    /// and phase snapshots. Other clients and intercepted requests continue.
    pub fn client_lost(&mut self, client: Client<'id>) -> Result<(), Error> {
        self.app(client)?;
        self.apps[client.row].owner = None;
        let bit = 1u64 << client.row;
        for registered in &mut self.registered {
            *registered &= !bit;
        }
        while let Some(index) = self.apps[client.row].callbacks.first() {
            if let Some(row) = self.rows[index].owner.as_mut() {
                row.eligible &= !bit;
                row.delivery = Delivery::Idle;
            }
            self.refresh(index);
        }
        // Unselected snapshot bits need no sweep; their serial fence excludes
        // any allocation that later reuses this client's slot.
        Ok(())
    }
    /// Actual physical native source closed. All its original outputs and resolver
    /// jobs remain explicitly canceled/retired; no payload is replayed to a new one.
    pub fn source_lost(&mut self, source: Source<'id>) -> Result<(), Error> {
        if self.source != Some(source) {
            return Err(Error::StaleGeneration);
        }
        self.source = None;
        for index in 0..self.rows.len() {
            if let Some(row) = self.rows[index].owner.as_mut()
                && row.source == source
            {
                row.phase = Phase::Dropped;
                if matches!(row.delivery, Delivery::Source(_)) {
                    row.delivery = Delivery::Idle;
                }
                // Source loss does not physically stop an application MQ.
                // Preserve that callback debt until its original MQ is retired.
                row.expired = true;
                self.refresh(index);
                self.update_expiry(index);
            }
        }
        Ok(())
    }
    /// Original native hard target expired or owner explicitly canceled. This
    /// leaves real external output/resolver debts until their actual retirement.
    pub fn abort(&mut self, request: Request<'id>) -> Result<(), Error> {
        let row = self.row_mut(request)?;
        row.expired = true;
        row.phase = Phase::Dropped;
        self.refresh(request.row);
        self.update_expiry(request.row);
        Ok(())
    }
    /// Logical expiry does not pretend to cancel a partial MQ or DNSSTUB job.
    pub fn expire(&mut self, now: u64) {
        while let Some(index) = self.expiry_head()
            && let Some(row) = self.rows[index].owner.as_mut()
            && now >= row.until
        {
            row.expired = true;
            row.phase = Phase::Dropped;
            self.refresh(index);
            self.update_expiry(index);
        }
    }
    /// Original rows, for caller-driven fair bounded work scheduling.
    pub fn requests(&self) -> impl Iterator<Item = Request<'id>> + '_ {
        self.rows.iter().enumerate().filter_map(|(i, slot)| {
            slot.owner.as_ref().map(|r| Request {
                scope: self.scope,
                row: i,
                serial: r.serial,
            })
        })
    }
    /// Release only an actual terminal row with all original external debts settled.
    pub fn retire(&mut self, r: Request<'id>) -> Result<(), Error> {
        let row = self.row(r)?;
        if row.phase != Phase::Dropped || row.delivery.has_output() || row.resolver.is_some() {
            return Err(Error::WouldBlock);
        }
        let payload = &self.rows[r.row]
            .owner
            .as_ref()
            .ok_or(Error::Conflict)?
            .payload;
        let used = self
            .used
            .checked_sub(payload.charge())
            .ok_or(Error::Conflict)?;
        self.payloads.release(r.row, payload)?;
        self.rows[r.row].owner = None;
        self.refresh(r.row);
        self.update_expiry(r.row);
        self.recycle_request(r.row);
        self.used = used;
        Ok(())
    }
    /// Exact configured local-MQ ceiling, for native construction consistency.
    pub const fn client_capacity(&self) -> usize {
        self.limits.clients
    }
    /// Exact maximum DNS bytes accepted by this original owner.
    pub const fn payload_limit(&self) -> usize {
        self.limits.payload_bytes
    }
    /// Exact configured request ceiling.
    pub const fn request_capacity(&self) -> usize {
        self.limits.requests
    }
    /// One original table row, checked only as read-only metadata.
    pub fn request_at(&self, index: usize) -> Option<Request<'id>> {
        self.rows.get(index)?.owner.as_ref().map(|row| Request {
            scope: self.scope,
            row: index,
            serial: row.serial,
        })
    }
    /// All original callbacks on this still-current client, before its actual
    /// physical source loss is applied. Read-only facts grant no new authority.
    pub fn client_outputs(
        &self,
        client: Client<'id>,
    ) -> Result<impl Iterator<Item = (Effect<'id>, OutputPhase)> + '_, Error> {
        self.app(client)?;
        let heads = self.apps[client.row].callbacks.output_heads();
        Ok(heads.into_iter().flat_map(move |mut next| {
            core::iter::from_fn(move || {
                let index = next.index()?;
                let slot = &self.rows[index];
                next = slot.ready.after;
                let row = slot.owner.as_ref()?;
                row.delivery.effect(self.request_at(index)?, row.source)
            })
        }))
    }
    /// Whether this live MQ still owns any sending or written callbacks.
    pub fn pending_client(&self, client: Client<'id>) -> Result<bool, Error> {
        self.app(client)?;
        Ok(self.apps[client.row].callbacks.has_output())
    }
    /// Active payload bytes in fixed storage, or retained payload capacity on the heap.
    pub const fn payload_bytes(&self) -> usize {
        self.used
    }
}
