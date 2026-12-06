//! Prepare one immutable STORE after-image and its original notifications.

use super::{
    Core, Decision, Delta, LabelScratch, Mutation, OwnedRecords, Reply, Row, Shared, SharedLabel,
    blank, copy, decode_records, grow,
    image::{ImageRows, Relocation, RowIndex, slots},
};
use crate::{
    Code, Normalized, RecordData, RecordSet, RecordType, SecretKeyView, policy, prepare_store,
};
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::namestore::RecordSets;

impl Core {
    /// Prepare one complete Store frame. `single_tx` makes the frame atomic.
    /// Otherwise a validation failure can commit the already valid prefix.
    /// Notifications describe each final changed label once.
    ///
    /// # Errors
    /// Capacity and overflow failures preserve the current authority.
    pub fn store(
        &mut self,
        key: SecretKeyView<'_>,
        sets: RecordSets<'_>,
        single_tx: bool,
        now: u64,
    ) -> Result<Decision, Error> {
        self.begin()?;
        let count = usize::from(sets.count());
        if count > self.limits.batch {
            return Err(Error::Capacity);
        }
        if count == 0 {
            return Ok(Decision::Immediate(Reply::Generic { code: Code::NONE }));
        }
        let zone = self.zone(key)?;
        let leases = self.reservation(count)?;
        let current = &self.current.0.image;
        let scope = current.scope(&zone);
        let mut row_count = current.rows().len();
        let mut edits: Vec<Edit> = slots(count)?;
        let mut next = self.next_record;
        let mut code = Code::NONE;
        let mut labels = LabelScratch::new();
        let mut workspace = RecordScratch::default();
        for set in sets.iter() {
            let set = set?;
            let name = match labels.normalize(set.label.bytes(), self.limits) {
                Ok(name) => name,
                Err(Error::InvalidInput | Error::TooLarge) => {
                    code = Code::LABEL_INVALID;
                    break;
                }
                Err(error) => return Err(error),
            };
            let at = edits.iter().position(|edit| edit.label.as_slice() == name);
            let (before, previous) = match at {
                Some(at) => (edits[at].before, edits[at].after.as_ref()),
                None => {
                    let before = scope.label(name);
                    (before, before.map(|row| self.current.row(row)).transpose()?)
                }
            };
            let previous_records = previous
                .map(|row| row.records.view().map(|view| view.records()))
                .transpose()?;
            if set.records.count() == 0
                && !previous_records.map_or(Ok(false), policy::has_non_tombstone)?
            {
                code = Code::RECORD_NOT_FOUND;
                break;
            }
            let expiry = previous_records.map_or(Ok(0), |records| {
                workspace.previous_floor(name, records, now)
            })?;
            let withdrawal = if at.is_some() {
                previous.and_then(Row::withdrawal)
            } else {
                previous
                    .zip(previous_records)
                    .map(|(row, records)| {
                        policy::private_horizon(name, records, row.withdrawal, now)
                    })
                    .transpose()?
                    .flatten()
            };
            let prepared = match workspace.prepare(
                name,
                set.records.records(),
                expiry,
                now,
                self.limits.records_per_set,
                self.critical,
            ) {
                Ok(prepared) => prepared,
                Err(Error::InvalidInput) => {
                    code = Code::RECORD_DATA_INVALID;
                    break;
                }
                Err(error) => return Err(error),
            };
            let label = match (at, previous) {
                (Some(at), _) => edits[at].label.clone(),
                (None, Some(row)) => row.label.clone(),
                (None, None) => Shared::new(copy(name)?),
            };
            let after = if prepared.records().is_empty() && withdrawal.is_none() {
                None
            } else {
                if prepared.records().len() > self.limits.records_per_set {
                    return Err(Error::Capacity);
                }
                let serial = next;
                next = next.checked_add(1).ok_or(Error::Overflow)?;
                Some(Row {
                    zone: zone.clone(),
                    label: label.clone(),
                    records: OwnedRecords::serialize(prepared.records(), self.limits.record_bytes)?,
                    hint: None,
                    serial,
                    withdrawal,
                })
            };
            match (previous.is_some(), after.is_some()) {
                (true, false) => row_count = row_count.checked_sub(1).ok_or(Error::Conflict)?,
                (false, true) => {
                    if row_count == self.limits.rows {
                        return Err(Error::Capacity);
                    }
                    row_count += 1;
                }
                _ => {}
            }
            match at {
                Some(at) => edits[at].after = after,
                None => edits.push(Edit {
                    label,
                    before,
                    after,
                }),
            }
        }
        if code != Code::NONE && (single_tx || edits.is_empty()) {
            return Ok(Decision::Immediate(Reply::Generic { code }));
        }
        let zones = scope.zones_after(row_count)?;
        if zones > self.limits.zones {
            return Err(Error::Capacity);
        }
        let (rows, deltas) = settle(current, edits, row_count, zones)?;
        self.plan(rows, deltas, Mutation::Store(code), next, leases)
            .map(Decision::Prepared)
    }
}

pub(super) struct Edit {
    pub(super) label: SharedLabel,
    pub(super) before: Option<RowIndex>,
    pub(super) after: Option<Row>,
}

pub(super) fn settle(
    current: &ImageRows,
    mut edits: Vec<Edit>,
    row_count: usize,
    zones: usize,
) -> Result<(ImageRows, Vec<Delta>), Error> {
    let mut relocations = slots(edits.iter().filter(|edit| edit.before.is_some()).count())?;
    let mut tail = slots(edits.iter().filter(|edit| edit.after.is_some()).count())?;
    let mut added = slots(
        edits
            .iter()
            .filter(|edit| edit.before.is_none() && edit.after.is_some())
            .count(),
    )?;
    let mut deltas = slots(edits.len())?;
    for (at, edit) in edits.iter().enumerate() {
        deltas.push(Delta {
            before: edit.before,
            after: None,
        });
        if let Some(before) = edit.before {
            relocations.push(Relocation {
                before,
                after: None,
            });
        }
        if let Some(row) = &edit.after {
            tail.push((row.serial(), at));
        }
    }
    relocations.sort_unstable_by_key(|row| row.before);
    tail.sort_unstable_by_key(|&(serial, _)| serial);

    let mut rows = slots(row_count)?;
    let mut changed = relocations.iter().peekable();
    for (position, row) in current.rows().iter().enumerate() {
        if changed
            .peek()
            .is_some_and(|change| change.before.get() == position)
        {
            changed.next();
        } else {
            rows.push(row.shared());
        }
    }
    for (_, at) in tail {
        let row = edits[at].after.take().ok_or(Error::Conflict)?;
        let after = RowIndex::new(rows.len())?;
        let delta = &mut deltas[at];
        delta.after = Some(after);
        if let Some(before) = delta.before {
            let change = relocations
                .binary_search_by_key(&before, |row| row.before)
                .map_err(|_| Error::Conflict)?;
            relocations[change].after = Some(after);
        } else {
            added.push(after);
        }
        rows.push(row);
    }
    drop(edits);
    if rows.len() != row_count {
        return Err(Error::Conflict);
    }
    deltas.retain(|delta| delta.before.is_some() || delta.after.is_some());
    Ok((current.replaced(rows, &relocations, added, zones)?, deltas))
}

// Borrowed descriptors only. The original request owns all input bytes, and
// only the selected serialization is retained in the after-image.
#[derive(Default)]
struct RecordScratch<'wire> {
    input: Vec<RecordData<'wire>>,
    output: Vec<RecordData<'wire>>,
    indices: Vec<usize>,
}

impl<'wire> RecordScratch<'wire> {
    fn previous_floor(
        &mut self,
        label: &[u8],
        records: RecordSet<'_>,
        now: u64,
    ) -> Result<u64, Error> {
        grow(&mut self.indices, records.len(), 0)?;
        policy::public_expiry(label, records, now, &mut self.indices)
    }

    fn prepare<'out>(
        &'out mut self,
        label: &[u8],
        records: RecordSet<'wire>,
        previous: u64,
        now: u64,
        maximum: usize,
        critical: fn(RecordType) -> bool,
    ) -> Result<Normalized<'out, 'wire>, Error> {
        decode_records(records, maximum, &mut self.input)?;
        grow(&mut self.output, self.input.len() + 1, blank())?;
        grow(&mut self.indices, self.input.len(), 0)?;
        prepare_store(
            label,
            &self.input,
            previous,
            now,
            &mut self.output,
            &mut self.indices,
            critical,
        )
    }
}
