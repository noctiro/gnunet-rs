//! Render an allocated query with borrowed descriptors and optional body reuse.

use super::{OwnedRecords, Row, Snapshot, Zone, blank, scratch};
use crate::{
    APEX, MAX_RECORDS, RecordData, RecordType, SecretKeyView,
    policy::{ReadPolicy, expiration_indexed},
};
use core::{num::NonZeroU64, ops::Range};
use gnunet_gnsrecord::RecordEncoding;
use gnunet_types::Error;

// Typical small sets fit on the stack; larger inputs use count-bounded scratch.
const INLINE_RECORDS: usize = 8;

// A serial view is interpretable only with its original snapshot.
pub(crate) struct SnapshotCursor {
    snapshot: Snapshot,
    serial: Range<usize>,
}

impl SnapshotCursor {
    pub(crate) const fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub(crate) fn row(&self) -> Option<&Row> {
        (!self.serial.is_empty()).then(|| self.snapshot.0.image.serial_row(self.serial.start))
    }

    pub(crate) fn advance(&mut self) -> Result<bool, Error> {
        self.serial.next().ok_or(Error::StaleGeneration)?;
        Ok(self.serial.is_empty())
    }
}

impl Snapshot {
    pub(crate) fn resolve_zone(&self, key: SecretKeyView<'_>) -> Option<&Zone> {
        self.0.image.resolve(key)
    }

    pub(crate) fn cursor(&self, zone: Option<&Zone>) -> Option<SnapshotCursor> {
        let serial = self.0.image.serial_range(zone);
        (!serial.is_empty()).then(|| SnapshotCursor {
            snapshot: self.clone(),
            serial,
        })
    }

    pub(super) fn nickname(
        &self,
        zone: &Zone,
        label: &[u8],
    ) -> Result<Option<RecordData<'_>>, Error> {
        if label == APEX {
            return Ok(None);
        }
        let Some(apex) = self.0.image.label(zone, APEX) else {
            return Ok(None);
        };
        for record in self.row(apex)?.records.view()?.records().iter() {
            let record = record?;
            if record.record_type == RecordType::NICK {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }
}

impl OwnedRecords {
    pub(super) fn project<'data>(
        &'data self,
        label: &[u8],
        policy: ReadPolicy,
        withdrawal: Option<NonZeroU64>,
        nickname: Option<RecordData<'data>>,
        critical: fn(RecordType) -> bool,
        maximum: usize,
    ) -> Result<(Self, u64), Error> {
        let original = self.view()?.records();
        let withdrawal = policy.private_withdrawal(withdrawal);
        let can_extend = nickname.is_some() || withdrawal.is_some();
        let required = original.len() + usize::from(can_extend);
        if required > MAX_RECORDS {
            return Err(Error::Capacity);
        }
        let mut inline = ([blank(); INLINE_RECORDS], [0; INLINE_RECORDS]);
        let (mut spill, mut offsets);
        let (selected, indices) = if required <= INLINE_RECORDS {
            (&mut inline.0[..required], &mut inline.1[..original.len()])
        } else {
            spill = scratch(required, blank())?;
            offsets = scratch(original.len(), 0usize)?;
            (spill.as_mut_slice(), offsets.as_mut_slice())
        };

        let mut count = 0;
        let mut contributing = 0;
        let mut rewritten = false;
        let floor = policy.visit(
            label,
            original,
            withdrawal,
            nickname,
            critical,
            |record, expiry, changed| {
                *selected.get_mut(count).ok_or(Error::Capacity)? = record;
                if expiry {
                    *indices.get_mut(contributing).ok_or(Error::Capacity)? = count;
                    contributing += 1;
                }
                count += 1;
                rewritten |= changed;
                Ok(())
            },
        )?;
        let selected = &selected[..count];
        let expires = expiration_indexed(selected, policy.now, floor, &mut indices[..contributing]);
        let encoding = RecordEncoding::new(selected)?;
        let len = encoding.encoded_len();
        if len > maximum {
            return Err(Error::Capacity);
        }
        // Recovery also accepts noncanonical zero padding. Only share an
        // unchanged body if its length already matches the canonical encoding.
        let body = if !rewritten && count == original.len() && len == self.serialized().len() {
            self.shared()
        } else {
            Self::encode_prepared(encoding)?
        };
        Ok((body, expires))
    }
}
