//! Select one authoritative serialized reply without a decoded input table.

use super::{
    RecordView, absolute_expiry, supplemental_nickname_for_expiry, tombstone, tombstone_floor,
    visible,
};
use crate::Filter;
use core::num::NonZeroU64;
use gnunet_gnsrecord::{
    RecordData, RecordFlags, RecordSet, RecordType, validate_authoritative_iter,
};
use gnunet_types::Error;

// A synthetic empty block needs a finite minimum for sealing even if there
// has never been an earlier block. A real predecessor is superseded by the
// publisher's durable nonce floor, independently of this minimum.
const WITHDRAWAL_MARKER_MICROS: u64 = 1_000_000;

#[derive(Clone, Copy)]
pub(crate) struct ReadPolicy {
    pub(crate) now: u64,
    pub(crate) view: RecordView,
}

impl ReadPolicy {
    pub(crate) fn private_withdrawal(self, horizon: Option<NonZeroU64>) -> Option<NonZeroU64> {
        match self.view {
            RecordView::Standard(filter)
                if filter.contains(Filter::INCLUDE_MAINTENANCE)
                    && !filter.contains(Filter::OMIT_PRIVATE) =>
            {
                horizon.filter(|deadline| deadline.get() >= self.now)
            }
            _ => None,
        }
    }

    /// Emit records in their reply order. The visitor receives each record,
    /// whether it contributes to expiry, and whether it differs from storage.
    /// Return the expiry floor even if every tombstone was filtered out.
    pub(crate) fn visit<'data>(
        self,
        label: &[u8],
        records: RecordSet<'data>,
        private_withdrawal: Option<NonZeroU64>,
        nickname: Option<RecordData<'data>>,
        mut critical: fn(RecordType) -> bool,
        mut emit: impl FnMut(RecordData<'data>, bool, bool) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let now = self.now;
        validate_authoritative_iter(label, records.iter(), |record| visible(*record, now))?;
        let mut floor = 0;
        let mut latest = None;
        let mut ordinary = false;
        for record in records.iter() {
            let original = record?;
            if private_withdrawal.is_some()
                && original.record_type == RecordType::TOMBSTONE
                && absolute_expiry(original, now) <= now
            {
                continue;
            }
            floor = tombstone_floor(original, now, floor);
            if let Some(record) = self.view.select(label, original, now, &mut critical) {
                if nickname.is_some() && !record.flags.contains(RecordFlags::MAINTENANCE) {
                    latest = Some(latest.unwrap_or(0).max(absolute_expiry(record, now)));
                }
                ordinary |= !record.flags.contains(RecordFlags::MAINTENANCE);
                emit(
                    record,
                    self.view.contributes_expiry(label, record),
                    !same_record(record, original),
                )?;
            }
        }
        if !ordinary && floor <= now && private_withdrawal.is_some() {
            // A maintenance-only stream can reconstruct a deleted label, even
            // if the publisher missed the STORE and needs a fresh inventory.
            let expiry = now
                .saturating_add(WITHDRAWAL_MARKER_MICROS)
                .min(u64::MAX - 1);
            if expiry > now {
                emit(tombstone(expiry), false, true)?;
                floor = expiry;
            }
        }
        if let Some(record) = supplemental_nickname_for_expiry(label, nickname, now, latest) {
            emit(record, false, true)?;
        }
        Ok(floor)
    }
}

fn same_record(selected: RecordData<'_>, original: RecordData<'_>) -> bool {
    selected.flags == original.flags
        && selected.expiration_time == original.expiration_time
        && selected.record_type == original.record_type
        && core::ptr::eq(selected.data, original.data)
}
