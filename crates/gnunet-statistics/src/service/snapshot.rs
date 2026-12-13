//! Owned metadata snapshots. Names remain in never-evicted original core rows.
use super::{ClientId, Persistent, Row, Statistics, Table, raw_uid};
use crate::{PERSIST_BIT, Reply, Selector, Set, Statistic};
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
            raw_uid: raw_uid(row.links.uid(), row.persistent),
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
    fn capture_rows(
        &self,
        count: usize,
        mut matching: impl Iterator<Item = Result<Frozen, Error>>,
    ) -> Result<(Table<Frozen, 1>, usize), Error> {
        if count == 0 {
            return Ok((Table::allocated(), 0));
        }
        if count == 1 {
            let entry = matching.next().ok_or(Error::Conflict)??;
            return Ok((Table::fixed([entry]), 0));
        }
        let available = self.available_bytes()?;
        let bytes = |entries: usize| {
            entries
                .checked_mul(size_of::<Frozen>())
                .ok_or(Error::Overflow)
        };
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
        let matching = self.matching_rows(selector);
        let count = matching.matching_count();
        let frozen = matching.map(|row| {
            let size = Reply::Value(row.statistic()).encoded_len()?;
            if size > frame_limit {
                return Err(Error::Capacity);
            }
            max_frame_bytes = max_frame_bytes.max(size);
            Ok(Frozen::from_row(row))
        });
        let (rows, bytes) = self.capture_rows(count, frozen)?;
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

    /// Borrow the current service order for repeated linear passes over the
    /// persistent SET stream. No extra row index or encoded buffer is allocated.
    pub fn persistent_snapshot(&self) -> Result<PersistentSnapshot<'_, N>, Error> {
        Ok(PersistentSnapshot {
            rows: self.persistent(),
        })
    }
}
/// An immutable borrowed database view in service order.
/// The core borrow prevents mutation until both preflight and write passes end.
pub struct PersistentSnapshot<'a, const N: usize> {
    rows: Persistent<'a, N>,
}
impl<'a, const N: usize> PersistentSnapshot<'a, N> {
    /// Repeat the same immutable absolute-persistent SET stream without allocating.
    pub fn iter(&self) -> impl Iterator<Item = Set<'a>> + '_ {
        self.rows.clone()
    }
}
