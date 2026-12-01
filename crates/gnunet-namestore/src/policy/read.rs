//! Select one authoritative serialized reply without a decoded input table.

use super::{
    RecordView, absolute_expiry, supplemental_nickname_for_expiry, tombstone_floor, visible,
};
use gnunet_gnsrecord::{RecordData, RecordSet, RecordType, validate_authoritative_iter};
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(crate) struct ReadPolicy {
    pub(crate) now: u64,
    pub(crate) view: RecordView,
}

impl ReadPolicy {
    /// Emit records in their reply order. The visitor receives each record,
    /// whether it contributes to expiry, and whether it differs from storage.
    /// Return the expiry floor even if every tombstone was filtered out.
    pub(crate) fn visit<'data>(
        self,
        label: &[u8],
        records: RecordSet<'data>,
        nickname: Option<RecordData<'data>>,
        mut critical: fn(RecordType) -> bool,
        mut emit: impl FnMut(RecordData<'data>, bool, bool) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        let now = self.now;
        validate_authoritative_iter(label, records.iter(), |record| visible(*record, now))?;
        let mut floor = 0;
        let mut latest = None;
        for record in records.iter() {
            let original = record?;
            floor = tombstone_floor(original, now, floor);
            if let Some(record) = self.view.select(label, original, now, &mut critical) {
                if nickname.is_some() {
                    latest = Some(latest.unwrap_or(0).max(absolute_expiry(record, now)));
                }
                emit(
                    record,
                    self.view.contributes_expiry(label, record),
                    !same_record(record, original),
                )?;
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
