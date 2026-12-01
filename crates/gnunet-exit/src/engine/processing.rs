//! One processing reservation per original outer CADET delivery.
use super::{
    Engine, Error, Flow, Input, InputBatch, MonoInstant, NonZeroU64, NonZeroUsize, PackedSlot, Rc,
};

pub(super) struct Batch {
    pub(super) serial: NonZeroU64,
    pub(super) expires: u64,
    pub(super) remaining: usize,
    pub(super) frames: NonZeroUsize,
}

impl Engine<'_> {
    /// Global inner-frame budget for unsettled outer deliveries.
    #[must_use]
    pub const fn processing_capacity(&self) -> usize {
        self.limits.processing_receipts
    }

    /// Processing lifetime in microseconds from original delivery admission.
    #[must_use]
    pub const fn input_lifetime(&self) -> u64 {
        self.limits.input_lifetime
    }

    /// Reserve the declared inner frame count for one original outer delivery.
    /// Each flow accepts one batch at a time, until its CADET receive credit settles.
    ///
    /// # Errors
    /// Refuses a stale/closed flow or a batch larger than the limit. Returns
    /// `WouldBlock` while an older input or a reservation occupies capacity.
    pub fn begin_batch(
        &mut self,
        flow: &Flow,
        frames: NonZeroUsize,
        now: MonoInstant,
    ) -> Result<InputBatch, Error> {
        let slot = self.flow_slot(flow)?;
        let now = self.time(now)?;
        let record = self.record(slot)?;
        self.check_flow_source(record)?;
        if record.closing || record.peer_closed {
            return Err(Error::Closed);
        }
        if frames.get() > self.limits.processing_receipts {
            return Err(Error::Capacity);
        }
        let reserved = self
            .processing_reserved
            .checked_add(frames.get())
            .filter(|&count| count <= self.limits.processing_receipts)
            .ok_or(Error::WouldBlock)?;
        if record.receipt.is_some() || record.batch.is_some() {
            return Err(Error::WouldBlock);
        }
        let expires = now
            .checked_add(self.limits.input_lifetime)
            .ok_or(Error::Overflow)?;
        let serial = self.serial()?;
        self.edit_record(slot, |r| {
            r.batch = Some(Batch {
                serial,
                expires,
                remaining: frames.get(),
                frames,
            });
        })?;
        self.processing_reserved = reserved;
        Ok(InputBatch {
            flow: flow.clone(),
            serial,
        })
    }

    fn batch_slot(&self, batch: &InputBatch) -> Result<PackedSlot, Error> {
        let slot = self.flow_slot(&batch.flow)?;
        self.record(slot)?
            .batch
            .as_ref()
            .filter(|record| record.serial == batch.serial)
            .map(|_| slot)
            .ok_or(Error::Stale)
    }

    /// Count one inner frame only after its original processing effect is issued.
    /// This permits the next inner frame to run while the outer ACK is still owed.
    ///
    /// # Errors
    /// Refuses foreign or stale capabilities, a closing flow, or an unissued receipt.
    pub fn processing_batched(&mut self, batch: &InputBatch, input: &Input) -> Result<(), Error> {
        let slot = self.batch_slot(batch)?;
        if slot != input.slot || !Rc::ptr_eq(&self.stamp, &input.owner) {
            return Err(Error::Stale);
        }
        self.edit_record(slot, |r| {
            let receipt = r
                .receipt
                .as_ref()
                .filter(|receipt| receipt.serial == input.serial)
                .ok_or(Error::Stale)?;
            let recorded = r.batch.as_mut().ok_or(Error::Stale)?;
            if r.closing || !receipt.issued() || recorded.remaining == 0 {
                return Err(Error::NotReady);
            }
            recorded.remaining -= 1;
            r.receipt = None;
            Ok(())
        })?
    }

    /// Release this completed batch after its original whole native ACK write.
    ///
    /// # Errors
    /// Refuses a stale batch or one whose inner processing has not completed.
    pub fn batch_acknowledged(&mut self, batch: &InputBatch) -> Result<(), Error> {
        let slot = self.batch_slot(batch)?;
        let recorded = self.edit_record(slot, |r| {
            if r.receipt.is_some() || r.batch.as_ref().is_none_or(|b| b.remaining != 0) {
                return Err(Error::NotReady);
            }
            r.batch.take().ok_or(Error::Stale)
        })??;
        self.processing_reserved -= recorded.frames.get();
        Ok(())
    }

    /// Release the original batch and any remaining inner receipt after actual
    /// channel retirement without manufacturing an ACK.
    ///
    /// # Errors
    /// Refuses a stale batch or a channel whose physical retirement is unproved.
    pub fn batch_retired(&mut self, batch: &InputBatch) -> Result<(), Error> {
        let slot = self.batch_slot(batch)?;
        let recorded = self.edit_record(slot, |r| {
            if !r.closing || !r.peer_closed {
                return Err(Error::NotReady);
            }
            let batch = r.batch.take().ok_or(Error::Stale)?;
            r.receipt = None;
            Ok(batch)
        })??;
        self.processing_reserved -= recorded.frames.get();
        Ok(())
    }

    /// A real native receive_done write acknowledged this unbatched receipt.
    pub fn acknowledged(&mut self, input: &Input) -> Result<(), Error> {
        self.settle_receipt(input, false)
    }

    /// The native host retired this unbatched action after actual close or drain.
    pub fn processing_retired(&mut self, input: &Input) -> Result<(), Error> {
        self.settle_receipt(input, true)
    }

    fn settle_receipt(&mut self, input: &Input, retired: bool) -> Result<(), Error> {
        if !Rc::ptr_eq(&self.stamp, &input.owner) {
            return Err(Error::Stale);
        }
        self.edit_record(input.slot, |r| {
            let receipt = r
                .receipt
                .as_ref()
                .filter(|receipt| receipt.serial == input.serial)
                .ok_or(Error::Stale)?;
            let settled = if retired { r.closing } else { receipt.issued() };
            if r.batch.is_some() || !settled {
                return Err(Error::NotReady);
            }
            r.receipt = None;
            Ok(())
        })?
    }
}
