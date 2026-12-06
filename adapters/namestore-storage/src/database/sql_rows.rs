//! Backend-independent checks for streamed SQL recovery and row mutations.

use gnunet_namestore::{ChangeKind, Changed, Limits, OwnedRecords, Row, SecretKey, Zone};
use gnunet_types::{AbsoluteTime, Error as Fault};
use std::num::NonZeroU64;
use zeroize::Zeroizing;

pub(super) struct Fields<'a> {
    pub(super) serial: u64,
    pub(super) key: &'a [u8],
    pub(super) label: &'a [u8],
    pub(super) count: u16,
    pub(super) records: &'a [u8],
    pub(super) hint: Option<&'a [u8]>,
    pub(super) withdrawal: Option<NonZeroU64>,
}

pub(super) struct Recovery {
    limits: Limits,
    rows: usize,
    retained: usize,
    previous: u64,
}

impl Recovery {
    pub(super) const fn new(limits: Limits) -> Self {
        Self {
            limits,
            rows: 0,
            retained: 0,
            previous: 0,
        }
    }

    pub(super) fn decode(&mut self, fields: Fields<'_>) -> Result<Row, Fault> {
        let Fields {
            serial,
            key,
            label,
            count,
            records,
            hint,
            withdrawal,
        } = fields;
        if serial <= self.previous {
            return Err(Fault::Storage);
        }
        if self.rows == self.limits.rows
            || usize::from(count) > self.limits.records_per_set
            || records.len() > self.limits.record_bytes
            || label.len() > self.limits.label_bytes
            || hint.is_some_and(|value| value.len() > self.limits.hint_bytes)
        {
            return Err(Fault::Capacity);
        }
        let retained = [
            size_of::<Row>(),
            key.len(),
            label.len(),
            records.len(),
            hint.map_or(0, <[u8]>::len),
        ]
        .into_iter()
        .try_fold(self.retained, usize::checked_add)
        .filter(|bytes| *bytes <= self.limits.image_bytes)
        .ok_or(Fault::Capacity)?;
        let zone = Zone::new(SecretKey::from_serialized(key)?);
        let len = u16::try_from(records.len()).map_err(|_| Fault::Capacity)?;
        let records = OwnedRecords::read_serialized(count, len, |out| {
            out.copy_from_slice(records);
            Ok::<_, Fault>(())
        })?;
        let hint = hint.map(copy).transpose()?.map(Zeroizing::new);
        let row = Row::restore(zone, copy(label)?, records, hint, serial, withdrawal)?;
        self.previous = serial;
        self.rows += 1;
        self.retained = retained;
        Ok(row)
    }
}

fn copy(bytes: &[u8]) -> Result<Vec<u8>, Fault> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| Fault::Capacity)?;
    out.extend_from_slice(bytes);
    Ok(out)
}

pub(super) enum Mutation<'a> {
    Delete(&'a Row),
    Insert(&'a Row),
    Update { before: &'a Row, after: &'a Row },
    Hint { before: &'a Row, after: &'a Row },
}

impl<'a> Mutation<'a> {
    pub(super) fn from_change(kind: ChangeKind, row: &Changed<'a>) -> Result<Self, Fault> {
        match (kind, row.before, row.after) {
            (ChangeKind::Store, Some(before), None) => Ok(Self::Delete(before)),
            (ChangeKind::RetireWithdrawals, Some(before), None)
                if before.withdrawal().is_some_and(|deadline| {
                    !AbsoluteTime::from_micros(deadline.get()).is_never()
                }) =>
            {
                Ok(Self::Delete(before))
            }
            (ChangeKind::Store, None, Some(after)) => Ok(Self::Insert(after)),
            (ChangeKind::Store, Some(before), Some(after)) => Ok(Self::Update { before, after }),
            (ChangeKind::EditBegin | ChangeKind::EditCancel, Some(before), Some(after))
                if before.serial() == after.serial() =>
            {
                Ok(Self::Hint { before, after })
            }
            _ => Err(Fault::Conflict),
        }
    }
}
