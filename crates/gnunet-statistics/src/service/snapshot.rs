//! Owned metadata snapshots. Names remain in never-evicted original core rows.
use super::{ClientId, Row, Statistics, Table, raw_uid};
use crate::{PERSIST_BIT, Reply, SET_PERSISTENT, Selector, Set, Statistic};
use alloc::vec::Vec;
use core::mem::size_of;
use gnunet_types::Error;
use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};

/// One original GET snapshot owned by its actual client generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotId {
    client: ClientId,
    generation: u64,
    max_frame_bytes: usize,
}

impl SnapshotId {
    /// Largest encoded frame in the captured reply stream, including END.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }
}
struct Frozen {
    value: u64,
    raw_uid: u32,
}
impl Frozen {
    fn from_row<const N: usize>(row: &Row<N>) -> Self {
        Self {
            value: row.value,
            raw_uid: raw_uid(row.uid, row.persistent),
        }
    }

    // Rows keep their original slots and names for the life of the service.
    fn slot(&self) -> usize {
        (self.raw_uid & !PERSIST_BIT) as usize
    }
}
pub(super) struct Active {
    rows: Table<Frozen, 1>,
    cursor: usize,
    bytes: usize,
}
impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    fn capture_order<T>(
        &self,
        count: usize,
        mut matching: impl Iterator<Item = Result<T, Error>>,
        slot: impl Fn(&T) -> usize,
    ) -> Result<(Table<T, 1>, usize), Error> {
        if count == 1 {
            let entry = matching.next().ok_or(Error::Conflict)??;
            return Ok((Table::fixed([entry]), 0));
        }
        let available = self
            .limits
            .max_retained_bytes
            .checked_sub(self.retained_bytes()?)
            .ok_or(Error::Capacity)?;
        let bytes = |entries: usize| entries.checked_mul(size_of::<T>()).ok_or(Error::Overflow);
        if bytes(count)? > available {
            return Err(Error::Capacity);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        let retained = bytes(entries.capacity())?;
        if retained > available {
            return Err(Error::Capacity);
        }
        for entry in matching {
            entries.push(entry?);
        }
        entries.sort_unstable_by_key(|entry| {
            core::cmp::Reverse(self.rows[slot(entry)].as_ref().map(Row::order))
        });
        Ok((Table::Allocated(entries), retained))
    }

    /// Capture the original matching set and values once, before releasing its
    /// immutable view. Row names never change or disappear during this core's
    /// lifetime; the original client generation owns the frozen metadata.
    /// No response or END has been sent or admitted by this call.
    pub fn snapshot(
        &mut self,
        client: ClientId,
        selector: Selector<'_>,
    ) -> Result<SnapshotId, Error> {
        self.snapshot_with_frame_limit(client, selector, MAX_MESSAGE_SIZE)
    }

    /// Capture a GET snapshot whose individual replies all fit the host's
    /// frame budget. A rejected snapshot does not claim the client's slot.
    pub fn snapshot_with_frame_limit(
        &mut self,
        client: ClientId,
        selector: Selector<'_>,
        frame_limit: usize,
    ) -> Result<SnapshotId, Error> {
        let slot = self.client_index(client)?;
        if self.clients[slot].snapshot.is_some() {
            return Err(Error::Conflict);
        }
        selector.encoded_len()?;
        let mut max_frame_bytes = HEADER_LEN;
        if frame_limit < max_frame_bytes {
            return Err(Error::Capacity);
        }
        let generation = self.clients[slot]
            .snapshot_generation
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let (count, matching) = self.matching_rows(selector);
        let frozen = matching.map(|row| {
            let size = Reply::Value(row.statistic()).encoded_len()?;
            if size > frame_limit {
                return Err(Error::Capacity);
            }
            max_frame_bytes = max_frame_bytes.max(size);
            Ok(Frozen::from_row(row))
        });
        let (rows, bytes) = self.capture_order(count, frozen, Frozen::slot)?;
        self.snapshots_retained += bytes;
        self.clients[slot].snapshot_generation = generation;
        self.clients[slot].snapshot = Some(Active {
            rows,
            cursor: 0,
            bytes,
        });
        Ok(SnapshotId {
            client,
            generation,
            max_frame_bytes,
        })
    }
    fn snapshot_slot(&self, id: SnapshotId) -> Result<usize, Error> {
        let slot = self.client_index(id.client)?;
        if self.clients[slot].snapshot_generation != id.generation {
            return Err(Error::StaleGeneration);
        }
        Ok(slot)
    }
    /// Borrow the next original snapshot reply without consuming it.
    pub fn next_snapshot_reply(&self, id: SnapshotId) -> Result<Reply<'_>, Error> {
        let snapshot = self.clients[self.snapshot_slot(id)?]
            .snapshot
            .as_ref()
            .ok_or(Error::StaleGeneration)?;
        Ok(if let Some(frozen) = snapshot.rows.get(snapshot.cursor) {
            let row = self
                .rows
                .get(frozen.slot())
                .and_then(Option::as_ref)
                .ok_or(Error::StaleGeneration)?;
            Reply::Value(Statistic {
                raw_uid: frozen.raw_uid,
                value: frozen.value,
                selector: row.selector(),
            })
        } else {
            Reply::End
        })
    }
    /// Encode the next original snapshot reply without consuming it.
    /// The caller must admit this exact frame before consuming the row.
    pub fn snapshot_reply(&self, id: SnapshotId, output: &mut [u8]) -> Result<usize, Error> {
        self.next_snapshot_reply(id)?.encode(output)
    }
    /// Commit one actual host-queue admission. True means the original END was
    /// admitted and snapshot metadata is now released, not that bytes were sent.
    pub fn consume_snapshot_reply(&mut self, id: SnapshotId) -> Result<bool, Error> {
        let slot = self.snapshot_slot(id)?;
        let snapshot = self.clients[slot]
            .snapshot
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        if snapshot.cursor < snapshot.rows.len() {
            snapshot.cursor += 1;
            return Ok(false);
        }
        self.release_snapshot(slot);
        Ok(true)
    }

    pub(super) fn release_snapshot(&mut self, slot: usize) {
        if let Some(snapshot) = self.clients[slot].snapshot.take() {
            self.snapshots_retained -= snapshot.bytes;
        }
    }

    /// Prepare one immutable persistent ordering index in O(R log R) time and
    /// actual O(persistent rows) metadata. It borrows names/values from this
    /// unchanged core for both preflight and writing, without encoded buffering.
    pub fn persistent_snapshot(&self) -> Result<PersistentSnapshot<'_, N>, Error> {
        let matching = self.rows[..self.row_count]
            .iter()
            .enumerate()
            .filter_map(|(index, row)| row.as_ref()?.persistent.then_some(index));
        let (order, bytes) =
            self.capture_order(matching.clone().count(), matching.map(Ok), |&slot| slot)?;
        self.persistent_retained.set(
            self.persistent_retained
                .get()
                .checked_add(bytes)
                .ok_or(Error::Overflow)?,
        );
        Ok(PersistentSnapshot {
            rows: &self.rows,
            order,
            retained: &self.persistent_retained,
            bytes,
        })
    }
}
/// An immutable borrowed database view with a bounded ordering index.
/// The core borrow prevents mutation until both preflight and write passes end.
pub struct PersistentSnapshot<'a, const N: usize> {
    rows: &'a [Option<Row<N>>],
    order: Table<usize, 1>,
    retained: &'a core::cell::Cell<usize>,
    bytes: usize,
}
impl<'a, const N: usize> PersistentSnapshot<'a, N> {
    /// Repeat the same immutable absolute-persistent SET stream without allocating.
    pub fn iter(&self) -> impl Iterator<Item = Set<'a>> + '_ {
        let rows = self.rows;
        self.order.iter().filter_map(move |&index| {
            rows[index].as_ref().map(|row| Set {
                selector: row.selector(),
                flags: SET_PERSISTENT,
                value: row.value,
            })
        })
    }
}

impl<const N: usize> Drop for PersistentSnapshot<'_, N> {
    fn drop(&mut self) {
        if let Some(remaining) = self.retained.get().checked_sub(self.bytes) {
            self.retained.set(remaining);
        }
    }
}
