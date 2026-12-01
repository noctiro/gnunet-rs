//! Native channel generations, scope lookup, and runnable peer work.

use super::{
    Fault, GroupId, Instant, Peer, cadet,
    slots::{self, NativeSlots, Slot, Timed},
};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded};
use std::{cmp::Ordering, ops::Range};

const INPUT_ALARM: usize = 0;
const CLOSE_ALARM: usize = 1;

pub(super) struct Input<'id> {
    pub(super) packet: cadet::Received<'id>,
    pub(super) at: usize,
    pub(super) hard: Instant,
}

pub(super) struct State<'id> {
    pub(super) opening: bool,
    phase: Phase,
    qualification_retired: bool,
    pub(super) input: Option<Input<'id>>,
    pub(super) send_pass: u64,
}

#[derive(Clone, Copy)]
enum Phase {
    Active,
    Revoked(Instant),
    RemoteClosed(Instant),
    RevokedAndRemoteClosed(Instant),
}

impl Phase {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Active => None,
            Self::Revoked(at) | Self::RemoteClosed(at) | Self::RevokedAndRemoteClosed(at) => {
                Some(at)
            }
        }
    }
}

impl State<'_> {
    pub(super) const fn revoked(&self) -> bool {
        matches!(
            self.phase,
            Phase::Revoked(_) | Phase::RevokedAndRemoteClosed(_)
        )
    }
    pub(super) const fn remote_closed(&self) -> bool {
        matches!(
            self.phase,
            Phase::RemoteClosed(_) | Phase::RevokedAndRemoteClosed(_)
        )
    }
    pub(super) const fn qualification_retired(&self) -> bool {
        self.qualification_retired
    }

    pub(super) fn revoke(&mut self, hard: Instant) {
        self.phase = match self.phase {
            Phase::Active => Phase::Revoked(hard),
            Phase::RemoteClosed(at) => Phase::RevokedAndRemoteClosed(at),
            phase => phase,
        };
    }

    pub(super) fn destroyed(&mut self, hard: Instant) {
        self.phase = match self.phase {
            Phase::Active => Phase::RemoteClosed(hard),
            Phase::Revoked(at) => Phase::RevokedAndRemoteClosed(at),
            phase => phase,
        };
    }

    pub(super) fn retire_qualification(&mut self) {
        self.qualification_retired = true;
    }

    fn runnable(&self) -> [bool; 2] {
        [
            self.remote_closed() || self.input.is_some(),
            matches!(self.phase, Phase::Revoked(_)),
        ]
    }
}

pub(super) struct Channel<'id> {
    pub(super) group: GroupId<'id>,
    pub(super) peer: Peer,
    pub(super) original: cadet::Channel<'id>,
    pub(super) state: State<'id>,
}

impl Timed<2> for Channel<'_> {
    fn alarms(&self) -> [Option<Instant>; 2] {
        let input = self
            .state
            .input
            .as_ref()
            .filter(|_| !self.state.revoked())
            .map(|input| input.hard);
        [input, self.state.phase.deadline()]
    }
}

pub(super) struct Entry<'a, 'id> {
    row: slots::Entry<'a, Channel<'id>, 2>,
    by_generation: &'a mut Vec<Slot>,
    by_scope: &'a mut Vec<Slot>,
    last_generation: &'a mut u64,
    scope_index: usize,
    group: GroupId<'id>,
    peer: Peer,
}

impl<'id> Entry<'_, 'id> {
    pub(super) fn insert(self, original: cadet::Channel<'id>, opening: bool) -> Slot {
        // The sole CADET client publishes increasing original generations,
        // even when an earlier channel's physical slot is reused or reattached.
        debug_assert!(original.value() > *self.last_generation);
        *self.last_generation = original.value();
        let slot = self.row.insert(Channel {
            group: self.group,
            peer: self.peer,
            original,
            state: State {
                opening,
                phase: Phase::Active,
                qualification_retired: false,
                input: None,
                send_pass: 0,
            },
        });
        self.by_generation.push(slot);
        self.by_scope.insert(self.scope_index, slot);
        slot
    }
}

pub(super) struct Channels<'id> {
    rows: NativeSlots<Channel<'id>, 2>,
    by_generation: Vec<Slot>,
    by_scope: Vec<Slot>,
    work: Vec<Slot>,
    destroy: Vec<Slot>,
    last_generation: u64,
    send_pass: u64,
}

impl<'id> Channels<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: NativeSlots::new(limit)?,
            by_generation: Vec::new(),
            by_scope: Vec::new(),
            work: Vec::new(),
            destroy: Vec::new(),
            last_generation: 0,
            send_pass: 0,
        })
    }

    pub(super) fn reserve(
        &mut self,
        group: GroupId<'id>,
        peer: Peer,
    ) -> Result<Entry<'_, 'id>, Fault> {
        let required = self.rows.len() + 1;
        let limit = self.rows.limit();
        for index in [
            &mut self.by_generation,
            &mut self.by_scope,
            &mut self.work,
            &mut self.destroy,
        ] {
            let additional = required - index.len();
            try_reserve_bounded(index, limit, additional)?;
        }
        let range = self.scope(group, Some(&peer));
        let row = self.rows.reserve()?;
        let scope_index =
            range.start + self.by_scope[range].partition_point(|&slot| slot < row.slot());
        Ok(Entry {
            row,
            by_generation: &mut self.by_generation,
            by_scope: &mut self.by_scope,
            last_generation: &mut self.last_generation,
            scope_index,
            group,
            peer,
        })
    }

    #[expect(
        clippy::expect_used,
        reason = "directory entries are removed with their original row"
    )]
    fn indexed(&self, slot: Slot) -> &Channel<'id> {
        self.get(slot).expect("live channel directory entry")
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&Channel<'id>> {
        self.rows.get(slot)
    }

    fn generation_index(&self, generation: u64) -> Option<usize> {
        self.by_generation
            .binary_search_by_key(&generation, |&slot| self.indexed(slot).original.value())
            .ok()
    }

    pub(super) fn find(&self, original: cadet::Channel<'id>) -> Option<Slot> {
        let slot = self.by_generation[self.generation_index(original.value())?];
        (self.indexed(slot).original == original).then_some(slot)
    }

    fn scope(&self, group: GroupId<'id>, peer: Option<&Peer>) -> Range<usize> {
        let compare = |&slot: &Slot| {
            let row = self.indexed(slot);
            (row.group.value(), peer.map(|_| &row.peer)).cmp(&(group.value(), peer))
        };
        let first = self
            .by_scope
            .partition_point(|slot| compare(slot) == Ordering::Less);
        let tail = &self.by_scope[first..];
        let count = if tail
            .first()
            .is_some_and(|&slot| self.indexed(slot).group == group)
        {
            tail.partition_point(|slot| compare(slot) != Ordering::Greater)
        } else {
            0
        };
        first..first + count
    }

    pub(super) fn has_group(&self, group: GroupId<'id>) -> bool {
        !self.scope(group, None).is_empty()
    }

    pub(super) fn peers(
        &self,
        group: GroupId<'id>,
        peer: &Peer,
    ) -> impl Iterator<Item = (Slot, &Channel<'id>)> {
        self.by_scope[self.scope(group, Some(peer))]
            .iter()
            .map(|&slot| (slot, self.indexed(slot)))
    }

    pub(super) fn edit<R>(
        &mut self,
        slot: Slot,
        edit: impl FnOnce(&mut State<'id>) -> R,
    ) -> Option<R> {
        let (result, old, new) = self.rows.edit(slot, |row| {
            let old = row.state.runnable();
            let result = edit(&mut row.state);
            (result, old, row.state.runnable())
        })?;
        for ((index, before), after) in [&mut self.work, &mut self.destroy]
            .into_iter()
            .zip(old)
            .zip(new)
        {
            if before != after {
                Self::set(index, slot, after);
            }
        }
        Some(result)
    }

    pub(super) fn revoke(&mut self, group: GroupId<'id>, peer: Option<&Peer>, hard: Instant) {
        for position in self.scope(group, peer) {
            let slot = self.by_scope[position];
            let _changed = self.edit(slot, |state| state.revoke(hard));
        }
    }

    pub(super) fn retire_qualification(&mut self, group: GroupId<'id>, peer: &Peer) {
        for position in self.scope(group, Some(peer)) {
            let slot = self.by_scope[position];
            let _changed = self.edit(slot, State::retire_qualification);
        }
    }

    fn set(index: &mut Vec<Slot>, slot: Slot, present: bool) {
        match index.binary_search(&slot) {
            Ok(position) if !present => {
                index.remove(position);
            }
            Err(position) if present => {
                debug_assert!(index.len() < index.capacity());
                index.insert(position, slot);
            }
            _ => {}
        }
    }

    pub(super) fn remove(&mut self, slot: Slot) -> Option<Channel<'id>> {
        let row = self.get(slot)?;
        let generation = self.generation_index(row.original.value())?;
        let scope = self.scope(row.group, Some(&row.peer));
        let index = scope.start + self.by_scope[scope].binary_search(&slot).ok()?;
        self.by_generation.remove(generation);
        self.by_scope.remove(index);
        Self::set(&mut self.work, slot, false);
        Self::set(&mut self.destroy, slot, false);
        let row = self.rows.remove(slot)?;
        // Work lists can become populated without allocating while handling I/O.
        // Their reservations can be discarded only once no channel needs them.
        if self.is_empty() {
            for index in [
                &mut self.by_generation,
                &mut self.by_scope,
                &mut self.work,
                &mut self.destroy,
            ] {
                *index = Vec::new();
            }
        } else {
            reclaim_sparse(&mut self.by_generation);
            reclaim_sparse(&mut self.by_scope);
        }
        Some(row)
    }

    pub(super) fn next(&self, from: usize) -> Option<Slot> {
        self.rows.next(from)
    }
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }
    pub(super) fn input_alarm(&self) -> Option<(Instant, Slot)> {
        self.rows.first(INPUT_ALARM)
    }
    pub(super) fn close_alarm(&self) -> Option<Instant> {
        self.rows.first(CLOSE_ALARM).map(|(at, _)| at)
    }
    pub(super) fn work_len(&self) -> usize {
        self.work.len()
    }
    pub(super) fn work_from(&self, from: usize) -> Option<Slot> {
        let position = self.work.partition_point(|slot| slot.offset() < from);
        self.work
            .get(position)
            .or_else(|| self.work.first())
            .copied()
    }
    pub(super) fn destroy_at(&self, position: usize) -> Option<Slot> {
        self.destroy.get(position).copied()
    }

    pub(super) fn start_send_pass(&mut self) -> u64 {
        self.send_pass = self.send_pass.wrapping_add(1);
        if self.send_pass == 0 {
            for position in 0..self.by_generation.len() {
                let _changed = self.edit(self.by_generation[position], |state| state.send_pass = 0);
            }
            self.send_pass = 1;
        }
        self.send_pass
    }
}
