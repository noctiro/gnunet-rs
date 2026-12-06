//! Retire expired local withdrawal evidence through the original writer.

use super::{
    Core, Mutation, Row, Transaction,
    image::{RowIndex, slots},
    store::{Edit, settle},
};
use crate::RecordType;
use core::num::NonZeroU64;
use gnunet_types::Error;

impl Row {
    pub(super) fn withdrawal_retirement(&self) -> Result<Option<NonZeroU64>, Error> {
        let Some(withdrawal) = self.withdrawal.filter(|_| self.hint.is_none()) else {
            return Ok(None);
        };
        let expiry = match self.records.count() {
            0 => withdrawal.get(),
            1 => {
                let record = self
                    .records
                    .view()?
                    .records()
                    .iter()
                    .next()
                    .ok_or(Error::Conflict)??;
                if record.record_type != RecordType::TOMBSTONE || record.has_relative_expiration() {
                    return Ok(None);
                }
                withdrawal.get().max(record.expiration_time)
            }
            _ => return Ok(None),
        };
        // A record is still visible at its expiry instant. The terminal time
        // is not a usable clock sample or a schedulable deadline.
        Ok(expiry
            .checked_add(1)
            .filter(|&at| at != u64::MAX)
            .and_then(NonZeroU64::new))
    }
}

impl Core {
    /// First clock sample at which the current image has a reclaimable row.
    #[must_use]
    pub fn next_withdrawal_retirement(&self) -> Option<NonZeroU64> {
        self.current.0.next_withdrawal_retirement
    }

    /// Stage at most one configured batch of expired withdrawal-only rows.
    /// Existing data, advisory hints and indefinite withdrawals are retained.
    /// The writer must settle the plan before either capacity or revision changes.
    ///
    /// # Errors
    /// Returns the original authority or retention error without removing rows.
    pub fn retire_withdrawals(&mut self, now: u64) -> Result<Option<Transaction>, Error> {
        self.begin()?;
        if now == u64::MAX {
            return Err(Error::TimeUncertain);
        }
        if self
            .next_withdrawal_retirement()
            .is_none_or(|at| at.get() > now)
        {
            return Ok(None);
        }
        let current = &self.current.0.image;
        let maximum = self.limits.batch.min(current.rows().len());
        let mut edits = slots(maximum)?;
        let mut origins = slots(maximum)?;
        for (at, row) in current.rows().iter().enumerate() {
            if row
                .withdrawal_retirement()?
                .is_some_and(|at| at.get() <= now)
            {
                edits.push(Edit {
                    label: row.label.clone(),
                    before: Some(RowIndex::new(at)?),
                    after: None,
                });
                origins.push(row.zone());
                if edits.len() == maximum {
                    break;
                }
            }
        }
        if edits.is_empty() {
            return Err(Error::Conflict);
        }
        let mut zones = current.zones();
        origins.sort_unstable_by_key(|zone| zone.identity());
        for group in origins.chunk_by(|left, right| left.identity() == right.identity()) {
            if current.scope(group[0]).len() == group.len() {
                zones -= 1;
            }
        }
        let leases = self.reservation(edits.len())?;
        let remaining = current.rows().len() - edits.len();
        let (image, deltas) = settle(current, edits, remaining, zones)?;
        self.plan(
            image,
            deltas,
            Mutation::RetireWithdrawals,
            self.next_record,
            leases,
        )
        .map(Some)
    }
}
