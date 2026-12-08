//! Native write receipts, which can outlive the common send-attempt history.
use super::{ClientId, DirectQueue, PacketOutcome, PeerId, SendState, Span, TxBook, slots};
use alloc::collections::VecDeque;
use gnunet_types::Error;
use gnunet_wire::official::communicator::Response;

pub(super) struct SendFrame {
    pub(super) mid: [u8; 8],
    queue: u32,
    peer: PeerId,
}

impl SendFrame {
    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let Response::Send(queue, mid, peer, _) = Response::decode(bytes).ok()? else {
            return None;
        };
        Some(Self {
            mid,
            queue,
            peer: PeerId(peer),
        })
    }

    pub(super) fn matches(&self, owner: &ClientId, queue: &DirectQueue) -> bool {
        queue.matches_communicator(owner, self.peer, self.queue)
    }
}

#[derive(Clone, Copy)]
pub(super) struct ChunkBinding {
    pub(super) job: u64,
    pub(super) span: Span,
}

enum Binding {
    Standalone { queue: DirectQueue, debit: u64 },
    // The original transfer remains live until every chunk receipt retires.
    Chunk(ChunkBinding),
}

enum Retention {
    Keep,
    Drop,
}

pub(super) struct Receipt {
    binding: Binding,
    pub(super) queue_debit: bool,
    pub(super) state: SendState,
}

impl Receipt {
    pub(super) fn standalone(queue: DirectQueue, debit: u64, queue_debit: bool) -> Self {
        Self::new(Binding::Standalone { queue, debit }, queue_debit)
    }

    pub(super) fn fragment(job: u64, span: Span, queue_debit: bool) -> Self {
        Self::new(Binding::Chunk(ChunkBinding { job, span }), queue_debit)
    }

    fn new(binding: Binding, queue_debit: bool) -> Self {
        Self {
            binding,
            queue_debit,
            state: SendState {
                ipc_exposed: false,
                ipc_written: false,
                packet: None,
            },
        }
    }

    pub(super) fn queue<'a>(&'a self, tx: &'a TxBook) -> Option<&'a DirectQueue> {
        match &self.binding {
            Binding::Standalone { queue, .. } => Some(queue),
            Binding::Chunk(chunk) => tx.transfer_queue(chunk.job),
        }
    }

    pub(super) const fn chunk(&self) -> Option<ChunkBinding> {
        match self.binding {
            Binding::Standalone { .. } => None,
            Binding::Chunk(chunk) => Some(chunk),
        }
    }

    pub(super) fn belongs(&self, job: u64) -> bool {
        self.chunk().is_some_and(|chunk| chunk.job == job)
    }

    pub(super) const fn debit(&self) -> u64 {
        match self.binding {
            Binding::Standalone { debit, .. } => debit,
            Binding::Chunk(_) => 0,
        }
    }

    // The host takes standalone outcomes separately. A chunk's terminal
    // outcome belongs to its parent, so a matching callback retires that row.
    fn record_outcome(
        &mut self,
        tx: &mut TxBook,
        outcome: PacketOutcome,
        matches_queue: impl FnOnce(&DirectQueue) -> bool,
    ) -> Retention {
        if self.state.packet.is_some() {
            return Retention::Keep;
        }
        let state = SendState {
            packet: Some(outcome),
            ..self.state
        };
        match &self.binding {
            Binding::Standalone { queue, .. } => {
                if matches_queue(queue) {
                    self.state = state;
                }
            }
            Binding::Chunk(chunk) => {
                if tx.finish_chunk_if(*chunk, state, matches_queue) {
                    return Retention::Drop;
                }
            }
        }
        Retention::Keep
    }
}

#[derive(Clone, Copy)]
pub(super) struct Position(usize);

struct Entry {
    serial: u64,
    slot: usize,
}

pub(super) struct Sends {
    // Engine MIDs are increasing and scoped to this ledger. Removing a receipt
    // may move index entries, but never needs to move unrelated receipts.
    index: VecDeque<Entry>,
    rows: slots::Arena<Receipt>,
    limit: usize,
}

impl Sends {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        slots::check_limit::<Entry>(limit)?;
        Ok(Self {
            index: VecDeque::new(),
            rows: slots::Arena::new(limit)?,
            limit,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub(super) fn room(&self) -> bool {
        self.len() < self.limit
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        slots::reserve_deque(&mut self.index, self.limit)?;
        self.rows.reserve(self.limit)
    }

    pub(super) fn push(&mut self, mid: [u8; 8], receipt: Receipt) {
        let serial = u64::from_be_bytes(mid);
        debug_assert!(self.index.back().is_none_or(|last| last.serial < serial));
        debug_assert!(self.index.len() < self.index.capacity());
        let slot = self.rows.insert(receipt);
        self.index.push_back(Entry { serial, slot });
    }

    pub(super) fn position(&self, mid: [u8; 8]) -> Option<Position> {
        let serial = u64::from_be_bytes(mid);
        let first = self.index.front()?.serial;
        if serial <= first {
            return (serial == first).then_some(Position(0));
        }
        let last = self.index.back()?.serial;
        if serial >= last {
            return (serial == last).then(|| Position(self.index.len() - 1));
        }
        self.index
            .binary_search_by_key(&serial, |entry| entry.serial)
            .ok()
            .map(Position)
    }

    pub(super) fn at(&self, position: Position) -> Option<&Receipt> {
        self.rows.get(self.index.get(position.0)?.slot)
    }

    pub(super) fn at_mut(&mut self, position: Position) -> Option<&mut Receipt> {
        self.rows.get_mut(self.index.get(position.0)?.slot)
    }

    pub(super) fn get(&self, mid: [u8; 8]) -> Option<&Receipt> {
        self.at(self.position(mid)?)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = ([u8; 8], &Receipt)> + '_ {
        self.index
            .iter()
            .filter_map(|entry| Some((entry.serial.to_be_bytes(), self.rows.get(entry.slot)?)))
    }

    pub(super) fn remove(&mut self, position: Position) -> Option<Receipt> {
        let entry = self.index.remove(position.0)?;
        self.rows.remove(entry.slot)
    }

    pub(super) fn record_outcome(
        &mut self,
        tx: &mut TxBook,
        mid: [u8; 8],
        outcome: PacketOutcome,
        matches_queue: impl FnOnce(&DirectQueue) -> bool,
    ) -> bool {
        let Some(position) = self.position(mid) else {
            return false;
        };
        if self.at_mut(position).is_some_and(|row| {
            matches!(
                row.record_outcome(tx, outcome, matches_queue),
                Retention::Drop
            )
        }) {
            drop(self.remove(position));
            return true;
        }
        false
    }

    pub(super) fn source_lost(&mut self, tx: &mut TxBook, owner: &ClientId) {
        self.retain_mut(|row| {
            matches!(
                row.record_outcome(tx, PacketOutcome::SourceLost, |queue| &queue.owner == owner),
                Retention::Keep
            )
        });
    }

    pub(super) fn retain_mut(&mut self, mut keep: impl FnMut(&mut Receipt) -> bool) -> usize {
        let before = self.index.len();
        self.index.retain(|entry| {
            if self.rows.get_mut(entry.slot).is_some_and(&mut keep) {
                return true;
            }
            drop(self.rows.remove(entry.slot));
            false
        });
        before - self.index.len()
    }

    pub(super) fn release_idle_storage(&mut self, keep: usize) {
        if self.is_empty() {
            if self.index.capacity() > keep {
                self.index = VecDeque::new();
            }
            self.rows.release_idle_storage(keep);
        }
    }
}
