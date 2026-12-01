//! Admission, indexing and scheduling for the room's resident messages.

use crate::{
    Error, Hash, HistorySlotCell, Limits, Slot,
    message_index::{self, MessageIndex},
    room_queues::BoundedList,
    slot_queue::{self, SlotQueue},
    slots::{Entry, EntryCell, Table, VacantSlot},
    state::{Authentication, Node},
    storage::Backing,
};
use core::{marker::PhantomData, mem::size_of, num::NonZeroU64};
use gnunet_types::Error as Fault;
#[cfg(feature = "alloc")]
use {
    super::decryption::{Ciphertext, DecryptionQueue, Word},
    crate::{Mode, slots::ExtendedSlot},
    alloc::vec::Vec,
};

#[cfg(feature = "alloc")]
mod accepted;
mod maintenance;
#[cfg(all(test, feature = "alloc"))]
mod tests;
mod work;
#[cfg(feature = "alloc")]
use accepted::{AcceptedRow, AcceptedRows};
pub use maintenance::HistoryMaintenanceCell;
pub(crate) use maintenance::PendingDiscourses;
use maintenance::{Maintenance, live_deletion, live_discourse};
pub(crate) use work::WorkState;

/// One message table cell in caller-owned room history storage.
pub struct HistoryNodeCell(Entry<Node>);

impl HistoryNodeCell {
    /// An unused message table cell.
    pub const fn empty() -> Self {
        Self(Entry::vacant())
    }
}

impl EntryCell<Node> for HistoryNodeCell {
    fn entry(&self) -> &Entry<Node> {
        &self.0
    }
    fn entry_mut(&mut self) -> &mut Entry<Node> {
        &mut self.0
    }
}

/// Caller-owned message metadata partitioned by room index.
/// Supply one node, index and work cell per message slot, plus
/// [`HistoryMaintenanceCell::cells_per_room`] maintenance cells per room.
pub struct RoomHistoryStorage<'id> {
    nodes: &'id mut [HistoryNodeCell],
    index: &'id mut [HistorySlotCell],
    ready: &'id mut [HistorySlotCell],
    maintenance: &'id mut [HistoryMaintenanceCell],
}

impl<'id> RoomHistoryStorage<'id> {
    /// Supply disjoint backing buffers for resident messages.
    pub const fn new(
        nodes: &'id mut [HistoryNodeCell],
        index: &'id mut [HistorySlotCell],
        ready: &'id mut [HistorySlotCell],
        maintenance: &'id mut [HistoryMaintenanceCell],
    ) -> Self {
        Self {
            nodes,
            index,
            ready,
            maintenance,
        }
    }

    pub(crate) fn partitions(self, limits: Limits) -> Result<impl Iterator<Item = Self>, Error> {
        let width = limits.messages_per_room;
        let cells = limits.rooms.checked_mul(width).ok_or(Fault::Overflow)?;
        let maintenance_width = HistoryMaintenanceCell::cells_per_room(width);
        let maintenance_cells = limits
            .rooms
            .checked_mul(maintenance_width)
            .ok_or(Fault::Overflow)?;
        if width == 0
            || self.nodes.len() != cells
            || self.index.len() != cells
            || self.ready.len() != cells
            || self.maintenance.len() != maintenance_cells
        {
            return Err(Fault::Capacity.into());
        }
        self.nodes.fill_with(HistoryNodeCell::empty);
        Ok(self
            .nodes
            .chunks_exact_mut(width)
            .zip(self.index.chunks_exact_mut(width))
            .zip(self.ready.chunks_exact_mut(width))
            .zip(self.maintenance.chunks_exact_mut(maintenance_width))
            .map(|(((nodes, index), ready), maintenance)| {
                Self::new(nodes, index, ready, maintenance)
            }))
    }
}

struct BorrowedNodes<'id>(&'id mut [HistoryNodeCell]);

impl<'id> BorrowedNodes<'id> {
    fn into_clean_cells(mut self) -> &'id mut [HistoryNodeCell] {
        let cells = core::mem::take(&mut self.0);
        cells.fill_with(HistoryNodeCell::empty);
        cells
    }
}

impl AsRef<[HistoryNodeCell]> for BorrowedNodes<'_> {
    fn as_ref(&self) -> &[HistoryNodeCell] {
        self.0
    }
}

impl AsMut<[HistoryNodeCell]> for BorrowedNodes<'_> {
    fn as_mut(&mut self) -> &mut [HistoryNodeCell] {
        self.0
    }
}

impl Drop for BorrowedNodes<'_> {
    fn drop(&mut self) {
        self.0.fill_with(HistoryNodeCell::empty);
    }
}

type NodeCells<'id> = Backing<HistoryNodeCell, BorrowedNodes<'id>>;
type NodeTable<'id> = Table<Node, NodeCells<'id>, HistoryNodeCell>;
type SlotCells<'id> = Backing<Slot, &'id mut [Slot]>;
type HistoryIndex<'id> = MessageIndex<SlotCells<'id>>;
type HistoryQueue<'id> = SlotQueue<SlotCells<'id>>;
pub(crate) type Frontier<'id> = BoundedList<'id, Hash>;

/// Reserve one index, work queue and frontier position for each backed
/// message slot. Only admission and recovery can grow these capacities.
pub(crate) struct RoomHistory<'id> {
    table: NodeTable<'id>,
    index: HistoryIndex<'id>,
    ready: HistoryQueue<'id>,
    paused_ready_budget: Option<usize>,
    maintenance: Maintenance<'id>,
    frontier: Frontier<'id>,
    logical_limit: usize,
    #[cfg(feature = "alloc")]
    accepted: Option<AcceptedRows>,
    #[cfg(feature = "alloc")]
    decryption: Option<DecryptionQueue>,
}

#[cfg(feature = "alloc")]
struct Growth<'id> {
    cells: NodeCells<'id>,
    index: SlotCells<'id>,
    ready: SlotCells<'id>,
    frontier: Frontier<'id>,
    accepted: Option<AcceptedRows>,
    decryption: Option<Vec<Word>>,
    maintenance: Option<Vec<HistoryMaintenanceCell>>,
    bytes: usize,
}

enum NodeSlot<'room, 'id> {
    Existing(VacantSlot<'room, Node>, PhantomData<&'id ()>),
    #[cfg(feature = "alloc")]
    Extended {
        slot: ExtendedSlot<'room, Node, NodeCells<'id>, HistoryNodeCell>,
        frontier: &'room mut Frontier<'id>,
        expanded: Frontier<'id>,
        decryption: Option<(&'room mut DecryptionQueue, Vec<Word>)>,
    },
}

impl NodeSlot<'_, '_> {
    fn insert(self, node: Node) -> Slot {
        match self {
            Self::Existing(slot, _) => slot.insert(node),
            #[cfg(feature = "alloc")]
            Self::Extended {
                slot,
                frontier,
                expanded,
                decryption,
            } => {
                let at = slot.insert(node);
                *frontier = expanded;
                if let Some((queue, words)) = decryption {
                    queue.install_words(words);
                }
                at
            }
        }
    }
}

pub(crate) struct Admission<'room, 'id> {
    node: NodeSlot<'room, 'id>,
    index: message_index::Vacant<'room, SlotCells<'id>>,
    ready: slot_queue::Vacant<'room, SlotCells<'id>>,
    maintenance: &'room mut Maintenance<'id>,
    #[cfg(feature = "alloc")]
    accepted: Option<&'room mut AcceptedRows>,
    #[cfg(feature = "alloc")]
    expanded_accepted: Option<AcceptedRows>,
    #[cfg(feature = "alloc")]
    expanded_maintenance: Option<Vec<HistoryMaintenanceCell>>,
    bytes: usize,
}

impl<'room, 'id> Admission<'room, 'id> {
    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn insert(self, mut node: Node) {
        node.work = WorkState::Ready;
        let (at, ready) = self.index_node(node);
        ready.insert(at);
    }

    #[cfg(all(test, feature = "alloc"))]
    fn insert_idle(self, mut node: Node) -> Slot {
        node.work = WorkState::Idle;
        let (at, ready) = self.index_node(node);
        ready.install_backing();
        at
    }

    fn index_node(self, node: Node) -> (Slot, slot_queue::Vacant<'room, SlotCells<'id>>) {
        let discourse = live_discourse(&node);
        let deletion = live_deletion(&node);
        #[cfg(feature = "alloc")]
        let (kind, sequence) = (node.kind, node.sequence);
        let at = self.node.insert(node);
        self.index.insert(at);
        #[cfg(feature = "alloc")]
        if let Some(accepted) = self.accepted {
            if let Some(expanded) = self.expanded_accepted {
                *accepted = expanded;
            }
            if let Some(row) = AcceptedRow::new(at, kind, sequence) {
                accepted.insert(row);
            }
        }
        #[cfg(feature = "alloc")]
        if let Some(words) = self.expanded_maintenance {
            self.maintenance.install(words);
        }
        if discourse {
            self.maintenance.track_discourse(at.index, true);
        }
        if let Some(due) = deletion {
            self.maintenance.schedule_deletion(at.index, due);
        }
        (at, self.ready)
    }
}

pub(crate) struct Replacement<'room, 'id> {
    at: Slot,
    node: &'room mut Node,
    ready: Option<slot_queue::Vacant<'room, SlotCells<'id>>>,
    maintenance: &'room mut Maintenance<'id>,
    #[cfg(feature = "alloc")]
    accepted: Option<&'room mut AcceptedRows>,
    #[cfg(feature = "alloc")]
    decryption: Option<&'room mut DecryptionQueue>,
}

impl Replacement<'_, '_> {
    pub(crate) fn original(&self) -> &Node {
        self.node
    }

    pub(crate) fn insert(self, mut node: Node) {
        node.work = WorkState::Ready;
        // Replacement installs the same signed hash in the same generation.
        // Its scheduled erasure does not depend on who supplies the bytes.
        node.delete_at = self.node.delete_at;
        node.deleted_by = self.node.deleted_by;
        #[cfg(feature = "alloc")]
        if let Some(accepted) = self.accepted {
            if let Some(old) = AcceptedRow::new(self.at, self.node.kind, self.node.sequence) {
                accepted.remove(old.sequence);
            }
            if let Some(row) = AcceptedRow::new(self.at, node.kind, node.sequence) {
                accepted.insert(row);
            }
        }
        #[cfg(feature = "alloc")]
        if let Some(queue) = self.decryption {
            queue.update(self.at.index, None);
        }
        self.maintenance
            .track_discourse(self.at.index, live_discourse(&node));
        *self.node = node;
        if let Some(ready) = self.ready {
            ready.insert(self.at);
        }
    }
}

impl<'id> RoomHistory<'id> {
    const SLOT_BYTES: usize =
        size_of::<HistoryNodeCell>() + size_of::<Hash>() + 2 * size_of::<Slot>();

    #[cfg(feature = "alloc")]
    pub(crate) fn owned(limit: usize, mode: Mode) -> Result<Self, Error> {
        Ok(Self {
            table: Table::start(Backing::Owned(Vec::new())),
            index: MessageIndex::in_storage(Backing::Owned(Vec::new())),
            ready: SlotQueue::in_storage(Backing::Owned(Vec::new())),
            paused_ready_budget: None,
            maintenance: Maintenance::owned(),
            frontier: Frontier::owned(limit, 0)?,
            logical_limit: limit,
            accepted: (mode == Mode::Service).then(AcceptedRows::default),
            decryption: mode.is_client().then(DecryptionQueue::default),
        })
    }

    pub(crate) fn fixed(storage: RoomHistoryStorage<'id>, frontier: Frontier<'id>) -> Self {
        Self {
            logical_limit: storage.nodes.len(),
            table: Table::start(Backing::fixed(BorrowedNodes(storage.nodes))),
            index: MessageIndex::in_storage(Backing::fixed(storage.index)),
            ready: SlotQueue::in_storage(Backing::fixed(storage.ready)),
            paused_ready_budget: None,
            maintenance: Maintenance::fixed(storage.maintenance),
            frontier,
            #[cfg(feature = "alloc")]
            accepted: None,
            #[cfg(feature = "alloc")]
            decryption: None,
        }
    }

    pub(crate) fn into_fixed(self) -> Option<(RoomHistoryStorage<'id>, Option<&'id mut [Hash]>)> {
        let storage = RoomHistoryStorage::new(
            self.table.into_storage().into_fixed()?.into_clean_cells(),
            self.index.into_storage().into_fixed()?,
            self.ready.into_storage().into_fixed()?,
            self.maintenance.into_fixed()?,
        );
        Some((storage, self.frontier.into_fixed()))
    }

    pub(crate) fn required_bytes(count: usize) -> Result<usize, Error> {
        count
            .checked_mul(Self::SLOT_BYTES)
            .and_then(|bytes| bytes.checked_add(Maintenance::required_bytes(count)))
            .ok_or_else(|| Fault::Overflow.into())
    }

    pub(crate) fn bytes(&self) -> Result<usize, Error> {
        let bytes = Self::bytes_for(
            self.table.storage().capacity(),
            self.frontier.capacity(),
            self.index.capacity(),
            self.ready.capacity(),
        )?
        .checked_add(self.maintenance.bytes())
        .ok_or(Fault::Overflow)?;
        #[cfg(feature = "alloc")]
        let bytes = bytes
            .checked_add(self.accepted.as_ref().map_or(0, AcceptedRows::bytes))
            .ok_or(Fault::Overflow)?
            .checked_add(self.decryption.as_ref().map_or(0, DecryptionQueue::bytes))
            .ok_or(Fault::Overflow)?;
        Ok(bytes)
    }

    fn bytes_for(
        cells: usize,
        frontier: usize,
        index: usize,
        ready: usize,
    ) -> Result<usize, Error> {
        [
            (cells, size_of::<HistoryNodeCell>()),
            (frontier, size_of::<Hash>()),
            (index, size_of::<Slot>()),
            (ready, size_of::<Slot>()),
        ]
        .into_iter()
        .try_fold(0usize, |bytes, (count, width)| {
            count
                .checked_mul(width)
                .and_then(|extra| bytes.checked_add(extra))
                .ok_or_else(|| Fault::Overflow.into())
        })
    }

    pub(crate) fn get(&self, at: Slot) -> Result<&Node, Error> {
        self.table.get(at)
    }

    pub(crate) fn get_mut(&mut self, at: Slot) -> Result<&mut Node, Error> {
        self.table.get_mut(at)
    }

    pub(crate) fn record_service_acceptance(
        &mut self,
        at: Slot,
        sequence: NonZeroU64,
        epoch: Hash,
        auth: Authentication,
    ) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        #[cfg(feature = "alloc")]
        if let Some(accepted) = &mut self.accepted {
            if let Some(old) = AcceptedRow::new(at, node.kind, node.sequence) {
                accepted.remove(old.sequence);
            }
            if let Some(row) = AcceptedRow::new(at, node.kind, sequence.get()) {
                accepted.insert(row);
            }
        }
        node.sequence = sequence.get();
        node.epoch = epoch;
        node.auth = Some(auth);
        node.epoch_indexed = true;
        // Erasure must leave a registered graph fact, even if semantic work is
        // still queued. Keep the original deadline of an earlier DELETE.
        self.maintenance
            .track_discourse(at.index, live_discourse(node));
        if let Some(due) = live_deletion(node) {
            self.maintenance.schedule_deletion(at.index, due);
        }
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn bootstrap_after(&self, mut after: u64) -> impl Iterator<Item = AcceptedRow> + '_ {
        let mut ordered = self.accepted.as_ref().map(|accepted| accepted.after(after));
        core::iter::from_fn(move || match &mut ordered {
            Some(rows) => rows.next().copied(),
            None => {
                // Fixed room storage has no owner-allocated order cells.
                let next = self
                    .table
                    .iter()
                    .filter(|(_, node)| node.sequence > after)
                    .filter_map(|(at, node)| AcceptedRow::new(at, node.kind, node.sequence))
                    .min_by_key(|row| row.sequence)?;
                after = next.sequence.get();
                Some(next)
            }
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }

    pub(crate) fn backed_slots(&self) -> usize {
        self.table.limit()
    }

    pub(crate) const fn logical_limit(&self) -> usize {
        self.logical_limit
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (Slot, &Node)> {
        self.table.iter()
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (Slot, &mut Node)> {
        self.table.iter_mut()
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn decryption(&mut self) -> Option<&mut DecryptionQueue> {
        self.decryption.as_mut()
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn pending_decryption(&self) -> impl Iterator<Item = &Hash> {
        self.table.iter().filter_map(|(_, node)| {
            (self.decryption.is_some() && Ciphertext::pending(node).is_some()).then_some(&node.hash)
        })
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn refresh_decryption(&mut self, at: Slot) -> Result<(), Error> {
        if let Some(queue) = &mut self.decryption {
            queue.update(at.index, Ciphertext::pending(self.table.get(at)?));
        }
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn wake_epoch_decryption(&mut self, epoch: &Hash) {
        if let Some(queue) = &mut self.decryption {
            queue.wake_secret(|index| {
                self.table
                    .slot_at(index)
                    .and_then(|at| self.table.get(at).ok())
                    .is_some_and(|node| node.epoch == *epoch)
            });
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn has_ready_decryption(&self) -> bool {
        self.decryption
            .as_ref()
            .is_some_and(DecryptionQueue::has_ready)
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn take_decryption(&mut self) -> Result<Option<Slot>, Error> {
        let Some(index) = self.decryption.as_mut().and_then(DecryptionQueue::next) else {
            return Ok(None);
        };
        Ok(Some(self.table.slot_at(index).ok_or(Fault::Conflict)?))
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn requeue_decryption(&mut self, at: Slot) {
        if let Some(queue) = &mut self.decryption {
            queue.requeue(at.index);
        }
    }

    pub(crate) fn slot_at(&self, index: usize) -> Option<Slot> {
        self.table.slot_at(index)
    }

    pub(crate) fn sorted_slots(&self) -> &[Slot] {
        &self.index
    }

    pub(crate) fn find(&self, hash: &Hash) -> Option<Slot> {
        self.index
            .find(hash, |slot| self.table.get(slot).map(|node| &node.hash))
    }

    pub(crate) fn frontier(&self) -> &[Hash] {
        &self.frontier
    }

    pub(crate) fn advance_frontier(&mut self, at: Slot) -> Result<(), Error> {
        let node = self.table.get(at)?;
        self.frontier
            .retain(|h| *h != node.hash && !node.parents.contains(h));
        self.frontier.push(node.hash)
    }

    pub(crate) fn insert_tip(&mut self, at: Slot) -> Result<bool, Error> {
        let hash = self.table.get(at)?.hash;
        if self.frontier.contains(&hash) {
            return Ok(false);
        }
        self.frontier.push(hash)?;
        Ok(true)
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn remove_tip(&mut self, index: usize) -> Result<(), Error> {
        self.frontier.swap_remove(index)
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn clear_frontier(&mut self) {
        self.frontier.clear();
    }

    /// Compact the index and work queue before retiring matching records. The selector
    /// must give the same answer for each record throughout the operation.
    pub(crate) fn remove_matching(
        &mut self,
        selected: impl Fn(Slot, &Node) -> bool,
        mut release: impl FnMut(Node) -> Result<(), Error>,
    ) -> Result<(), Error> {
        for (at, node) in self.table.iter() {
            if selected(at, node) && self.frontier.contains(&node.hash) {
                return Err(Fault::Conflict.into());
            }
        }
        let keep = |at| self.table.get(at).is_ok_and(|node| !selected(at, node));
        self.index.retain(keep);
        self.ready.retain(keep);
        #[cfg(feature = "alloc")]
        if let Some(accepted) = &mut self.accepted {
            accepted.retain(keep);
        }
        let mut outcome = Ok(());
        for i in 0..self.backed_slots() {
            if let Some(at) = self.table.slot_at(i)
                && selected(at, self.table.get(at)?)
            {
                self.remove_maintenance(at)?;
                #[cfg(feature = "alloc")]
                if let Some(queue) = &mut self.decryption {
                    queue.update(at.index, None);
                }
                // Finish retiring slots even if custody cleanup fails.
                outcome = outcome.and(release(self.table.remove(at)?));
            }
        }
        outcome
    }

    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn remove(&mut self, at: Slot) -> Result<(), Error> {
        self.remove_matching(|slot, _| slot == at, |_| Ok(()))
    }

    /// Check the logical limit before authenticating a new frame.
    pub(crate) fn check_slot(&self) -> Result<(), Error> {
        self.slot_extension().map(|_| ())
    }

    pub(crate) fn minimum_extra_bytes(&self) -> Result<usize, Error> {
        let Some(minimum) = self.slot_extension()? else {
            return Ok(0);
        };
        let bytes = Self::SLOT_BYTES;
        #[cfg(feature = "alloc")]
        let bytes = bytes
            .checked_add(
                self.accepted
                    .as_ref()
                    .map_or(0, |rows| rows.bytes_for(minimum) - rows.bytes()),
            )
            .ok_or(Fault::Overflow)?
            .checked_add(self.maintenance.bytes_for(minimum) - self.maintenance.bytes())
            .ok_or(Fault::Overflow)?
            .checked_add(
                self.decryption
                    .as_ref()
                    .map_or(0, |queue| queue.bytes_for(minimum) - queue.bytes()),
            )
            .ok_or(Fault::Overflow)?;
        #[cfg(not(feature = "alloc"))]
        let _minimum = minimum;
        Ok(bytes)
    }

    fn slot_extension(&self) -> Result<Option<usize>, Error> {
        match self.table.next_key() {
            Ok(_) => Ok(None),
            #[cfg(feature = "alloc")]
            Err(Error::Protocol(Fault::Capacity)) if self.backed_slots() < self.logical_limit => {
                Ok(Some(self.backed_slots() + 1))
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "alloc")]
    fn growth(&self, minimum: usize, budget: usize) -> Result<Growth<'id>, Error> {
        fn slot_cells<'id>(count: usize) -> Result<SlotCells<'id>, Error> {
            let mut cells = Vec::new();
            cells
                .try_reserve_exact(count)
                .map_err(|_| Fault::Capacity)?;
            cells.resize(cells.capacity(), Slot::empty());
            Ok(Backing::Owned(cells))
        }
        if !matches!(self.table.storage(), Backing::Owned(_)) {
            return Err(Fault::Capacity.into());
        }
        let before = self.bytes()?;
        let affordable = before.saturating_add(budget) / Self::SLOT_BYTES;
        let target = self
            .backed_slots()
            .saturating_mul(2)
            .max(minimum)
            .min(self.logical_limit)
            .min(affordable);
        let count = self.growth_slots(minimum, target, before.saturating_add(budget))?;
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        cells.resize_with(count, HistoryNodeCell::empty);
        let cells = Backing::Owned(cells);
        let frontier = self.frontier.copy_with_capacity(count)?;
        let index = slot_cells(count)?;
        let ready = slot_cells(count)?;
        let accepted = self
            .accepted
            .as_ref()
            .map(|rows| rows.copy_with_capacity(count))
            .transpose()?;
        let maintenance = self.maintenance.extend_for(count)?;
        let decryption = self
            .decryption
            .as_ref()
            .map(|q| q.extend_for(count))
            .transpose()?
            .flatten();
        let decryption_bytes = decryption.as_ref().map_or_else(
            || self.decryption.as_ref().map_or(0, DecryptionQueue::bytes),
            |words| words.capacity() * size_of::<Word>(),
        );
        let bytes = Self::bytes_for(
            cells.capacity(),
            frontier.capacity(),
            index.capacity(),
            ready.capacity(),
        )?
        .checked_add(maintenance.as_ref().map_or_else(
            || self.maintenance.bytes(),
            |words| words.capacity() * size_of::<HistoryMaintenanceCell>(),
        ))
        .ok_or(Fault::Overflow)?
        .checked_add(decryption_bytes)
        .ok_or(Fault::Overflow)?
        .checked_add(accepted.as_ref().map_or(0, AcceptedRows::bytes))
        .ok_or(Fault::Overflow)?
        .checked_sub(before)
        .ok_or(Fault::Conflict)?;
        if bytes > budget {
            return Err(Fault::Capacity.into());
        }
        Ok(Growth {
            cells,
            index,
            ready,
            frontier,
            accepted,
            decryption,
            maintenance,
            bytes,
        })
    }

    #[cfg(feature = "alloc")]
    fn growth_slots(&self, minimum: usize, target: usize, budget: usize) -> Result<usize, Error> {
        if target < minimum {
            return Err(Fault::Capacity.into());
        }
        let fits = |count| {
            Self::required_bytes(count).is_ok_and(|base| {
                let extra_maintenance =
                    self.maintenance.bytes_for(count) - Maintenance::required_bytes(count);
                let decryption = self
                    .decryption
                    .as_ref()
                    .map_or(0, |queue| queue.bytes_for(count));
                let accepted = self
                    .accepted
                    .as_ref()
                    .map_or(0, |rows| rows.bytes_for(count));
                base.checked_add(extra_maintenance)
                    .and_then(|bytes| bytes.checked_add(decryption))
                    .and_then(|bytes| bytes.checked_add(accepted))
                    .is_some_and(|bytes| bytes <= budget)
            })
        };
        if fits(target) {
            return Ok(target);
        }
        if !fits(minimum) {
            return Err(Fault::Capacity.into());
        }
        let (mut low, mut high) = (minimum, target);
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if fits(mid) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        Ok(low)
    }

    pub(crate) fn prepare_admission(
        &mut self,
        hash: &Hash,
        metadata_budget: usize,
    ) -> Result<Admission<'_, 'id>, Error> {
        #[cfg(feature = "alloc")]
        if let Some(minimum) = self.slot_extension()? {
            let growth = self.growth(minimum, metadata_budget)?;
            let index = self.index.vacant_in(
                hash,
                |at| self.table.get(at).map(|node| &node.hash),
                Some(growth.index),
            )?;
            let ready = self.ready.vacant_in(Some(growth.ready))?;
            let slot = self.table.extended_slot(growth.cells)?;
            return Ok(Admission {
                node: NodeSlot::Extended {
                    slot,
                    frontier: &mut self.frontier,
                    expanded: growth.frontier,
                    decryption: self.decryption.as_mut().zip(growth.decryption),
                },
                index,
                ready,
                maintenance: &mut self.maintenance,
                accepted: self.accepted.as_mut(),
                expanded_accepted: growth.accepted,
                expanded_maintenance: growth.maintenance,
                bytes: growth.bytes,
            });
        }
        #[cfg(not(feature = "alloc"))]
        let _ = metadata_budget;
        let index = self
            .index
            .vacant(hash, |at| self.table.get(at).map(|node| &node.hash))?;
        let ready = self.ready.vacant()?;
        let node = NodeSlot::Existing(self.table.vacant()?, PhantomData);
        Ok(Admission {
            node,
            index,
            ready,
            maintenance: &mut self.maintenance,
            #[cfg(feature = "alloc")]
            accepted: self.accepted.as_mut(),
            #[cfg(feature = "alloc")]
            expanded_accepted: None,
            #[cfg(feature = "alloc")]
            expanded_maintenance: None,
            bytes: 0,
        })
    }

    pub(crate) fn prepare_replacement(&mut self, at: Slot) -> Result<Replacement<'_, 'id>, Error> {
        let node = self.table.get_mut(at)?;
        let ready = node.work.prepare_ready(&mut self.ready, at)?;
        Ok(Replacement {
            at,
            node,
            ready,
            maintenance: &mut self.maintenance,
            #[cfg(feature = "alloc")]
            accepted: self.accepted.as_mut(),
            #[cfg(feature = "alloc")]
            decryption: self.decryption.as_mut(),
        })
    }

    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn insert_idle(&mut self, node: Node) -> Result<Slot, Error> {
        Ok(self
            .prepare_admission(&node.hash, usize::MAX)?
            .insert_idle(node))
    }

    pub(crate) fn reserve_restore(
        &mut self,
        minimum: usize,
        budget: usize,
    ) -> Result<usize, Error> {
        if minimum <= self.backed_slots() {
            return Ok(0);
        }
        #[cfg(feature = "alloc")]
        {
            let growth = self.growth(minimum, budget)?;
            let index = self.index.copy_to(growth.index)?;
            let ready = self.ready.copy_to(growth.ready)?;
            self.table.extend_restore(growth.cells)?;
            self.index = index;
            self.ready = ready;
            self.frontier = growth.frontier;
            self.accepted = growth.accepted;
            if let Some(words) = growth.maintenance {
                self.maintenance.install(words);
            }
            if let Some((queue, words)) = self.decryption.as_mut().zip(growth.decryption) {
                queue.install_words(words);
            }
            Ok(growth.bytes)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = budget;
            Err(Fault::Capacity.into())
        }
    }

    pub(crate) fn restore_node(&mut self, at: Slot, mut node: Node) -> Result<(), Error> {
        let index = self
            .index
            .vacant(&node.hash, |at| self.table.get(at).map(|node| &node.hash))?;
        node.work = WorkState::Idle;
        #[cfg(feature = "alloc")]
        let accepted = AcceptedRow::new(at, node.kind, node.sequence);
        self.table.restore_entry(at.index, at.generation, node)?;
        index.insert(at);
        #[cfg(feature = "alloc")]
        if let Some((ordered, row)) = self.accepted.as_mut().zip(accepted) {
            ordered.restore(row);
        }
        self.restore_timer(at)?;
        self.refresh_discourse(at)?;
        #[cfg(feature = "alloc")]
        self.refresh_decryption(at)?;
        self.refresh_waiting(at)
    }

    pub(crate) fn finish_restore(&mut self) {
        self.table.finish_restore();
        #[cfg(feature = "alloc")]
        if let Some(accepted) = &mut self.accepted {
            accepted.finish_restore();
        }
    }
}
