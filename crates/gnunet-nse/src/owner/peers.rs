//! Stable inline peer rows and slot orders for original timers and output.

use super::{Alarm, AlarmKind, EffectId, Fields, PeerId, SignRequest, TransmissionId};
use crate::history::PeerFloor;
use gnunet_types::Error;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Slot(u32);

impl Slot {
    pub(super) const fn index(self) -> usize {
        self.0 as usize
    }

    pub(super) const fn after(self) -> usize {
        self.index() + 1
    }
}

#[derive(Clone, Copy)]
pub(super) struct PeerAlarm<'i> {
    pub(super) id: EffectId<'i>,
    pub(super) at: u64,
}

impl<'i> PeerAlarm<'i> {
    pub(super) const fn lease(self, peer: PeerId<'i>) -> Alarm<'i> {
        Alarm {
            id: self.id,
            kind: AlarmKind::Peer(peer),
            at: self.at,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Phase {
    ToSign,
    Signing,
    CancelledSign,
    ToSend,
    Sending { admitted: bool },
}

#[derive(Clone, Copy)]
pub(super) struct Output<'i> {
    pub(super) id: EffectId<'i>,
    pub(super) epoch: EffectId<'i>,
    pub(super) frame: Fields,
    pub(super) phase: Phase,
}

impl<'i> Output<'i> {
    pub(super) const fn sign(self, peer: PeerId<'i>) -> SignRequest<'i> {
        SignRequest {
            id: self.id,
            peer,
            epoch: self.epoch,
            frame: self.frame,
        }
    }
}

pub(super) struct Peer<'i> {
    pub(super) id: PeerId<'i>,
    pub(super) key: [u8; 32],
    pub(super) previous: bool,
    pub(super) needs_schedule: bool,
    pub(super) alarm: Option<PeerAlarm<'i>>,
    pub(super) deferred: bool,
    pub(super) output: Option<Output<'i>>,
}

impl Peer<'_> {
    pub(super) fn release_output(&mut self) {
        self.output = None;
        if core::mem::take(&mut self.deferred) {
            self.needs_schedule = true;
        }
    }

    pub(super) fn cancel_unsubmitted(&mut self) {
        if let Some(output) = &mut self.output {
            match output.phase {
                Phase::Signing => output.phase = Phase::CancelledSign,
                Phase::ToSign | Phase::ToSend => self.output = None,
                Phase::CancelledSign | Phase::Sending { .. } => {}
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Keys {
    schedule: bool,
    phase: Option<Phase>,
    at: Option<u64>,
}

impl Keys {
    fn of(peer: &Peer<'_>) -> Self {
        Self {
            schedule: peer.needs_schedule,
            phase: peer.output.as_ref().map(|output| output.phase),
            at: peer.alarm.map(|alarm| alarm.at),
        }
    }
}

struct Order<const P: usize> {
    slots: [Slot; P],
    len: usize,
}

impl<const P: usize> Order<P> {
    const fn new() -> Self {
        Self {
            slots: [Slot(0); P],
            len: 0,
        }
    }

    fn slots(&self) -> &[Slot] {
        &self.slots[..self.len]
    }

    fn insert(&mut self, rank: usize, slot: Slot) {
        self.slots.copy_within(rank..self.len, rank + 1);
        self.slots[rank] = slot;
        self.len += 1;
    }

    fn remove(&mut self, rank: usize) {
        self.slots.copy_within(rank + 1..self.len, rank);
        self.len -= 1;
    }

    fn set(&mut self, slot: Slot, present: bool) {
        match self.slots().binary_search(&slot) {
            Ok(rank) if !present => self.remove(rank),
            Err(rank) if present => self.insert(rank, slot),
            _ => {}
        }
    }

    fn first(&self) -> Option<Slot> {
        self.slots().first().copied()
    }

    fn from(&self, cursor: usize) -> Option<Slot> {
        let slots = self.slots();
        let rank = self.rotation_rank(cursor);
        slots.get(rank).or_else(|| slots.first()).copied()
    }

    fn rotation_rank(&self, cursor: usize) -> usize {
        self.slots().partition_point(|slot| slot.index() < cursor)
    }

    fn rotating(&self, cursor: usize) -> impl Iterator<Item = Slot> + '_ {
        let (earlier, later) = self.slots().split_at(self.rotation_rank(cursor));
        later.iter().chain(earlier).copied()
    }
}

pub(super) struct Admitted<'i, T> {
    pub(super) id: TransmissionId<'i>,
    pub(super) receipt: T,
    pub(super) hops: u32,
}

pub(super) struct Peers<'i, const P: usize> {
    rows: [Option<Peer<'i>>; P],
    live: Order<P>,
    floor: PeerFloor,
    schedule: Order<P>,
    sign: Order<P>,
    send: Order<P>,
    alarms: Order<P>,
}

impl<'i, const P: usize> Peers<'i, P> {
    pub(super) const fn new() -> Self {
        Self {
            rows: [const { None }; P],
            live: Order::new(),
            floor: PeerFloor::EMPTY,
            schedule: Order::new(),
            sign: Order::new(),
            send: Order::new(),
            alarms: Order::new(),
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.live.len
    }

    pub(super) const fn floor(&self) -> PeerFloor {
        self.floor
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&Peer<'i>> {
        self.rows.get(slot.index())?.as_ref()
    }

    pub(super) fn locate(&self, id: PeerId<'i>) -> Result<Slot, Error> {
        self.get(id.slot)
            .filter(|peer| peer.id == id)
            .map(|_| id.slot)
            .ok_or(Error::Stale)
    }

    pub(super) fn vacant(&self, key: &[u8; 32]) -> Result<Slot, Error> {
        let mut vacant = self.len();
        for (rank, &slot) in self.live.slots().iter().enumerate() {
            if self.get(slot).is_some_and(|peer| &peer.key == key) {
                return Err(Error::Conflict);
            }
            if slot.index() != rank {
                vacant = vacant.min(rank);
            }
        }
        if vacant >= P {
            return Err(Error::Capacity);
        }
        Ok(Slot(u32::try_from(vacant).map_err(|_| Error::Capacity)?))
    }

    pub(super) fn insert(&mut self, id: PeerId<'i>, key: [u8; 32]) {
        let slot = id.slot;
        debug_assert!(self.rows[slot.index()].is_none());
        self.rows[slot.index()] = Some(Peer {
            id,
            key,
            previous: true,
            needs_schedule: true,
            alarm: None,
            deferred: false,
            output: None,
        });
        self.live.set(slot, true);
        self.floor = PeerFloor::from_count(self.len());
        self.schedule.set(slot, true);
    }

    pub(super) fn remove(&mut self, slot: Slot) -> Result<(), Error> {
        let removed = self.rows[slot.index()].take().ok_or(Error::Stale)?;
        self.reindex(slot, Keys::of(&removed), Keys::default());
        self.live.set(slot, false);
        self.floor = PeerFloor::from_count(self.len());
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        for slot in self.live.slots() {
            self.rows[slot.index()] = None;
        }
        self.live.len = 0;
        self.floor = PeerFloor::EMPTY;
        self.schedule.len = 0;
        self.sign.len = 0;
        self.send.len = 0;
        self.alarms.len = 0;
    }

    pub(super) fn edit<R>(
        &mut self,
        slot: Slot,
        edit: impl FnOnce(&mut Peer<'i>) -> R,
    ) -> Result<R, Error> {
        let row = self.rows[slot.index()].as_mut().ok_or(Error::Stale)?;
        let before = Keys::of(row);
        let result = edit(row);
        let after = Keys::of(row);
        self.reindex(slot, before, after);
        Ok(result)
    }

    pub(super) fn edit_each(
        &mut self,
        mut edit: impl FnMut(Slot, &mut Peer<'i>),
    ) -> Result<(), Error> {
        for rank in 0..self.live.len {
            let slot = self.live.slots[rank];
            self.edit(slot, |peer| edit(slot, peer))?;
        }
        Ok(())
    }

    fn alarm_key(&self, slot: Slot) -> (Option<u64>, Slot) {
        (
            self.get(slot).and_then(|p| p.alarm).map(|alarm| alarm.at),
            slot,
        )
    }

    fn reindex(&mut self, slot: Slot, before: Keys, after: Keys) {
        if before.schedule != after.schedule {
            self.schedule.set(slot, after.schedule);
        }
        for (phase, order) in [
            (Phase::ToSign, &mut self.sign),
            (Phase::ToSend, &mut self.send),
        ] {
            let ready = after.phase == Some(phase);
            if (before.phase == Some(phase)) != ready {
                order.set(slot, ready);
            }
        }
        if before.at == after.at {
            return;
        }
        if before.at.is_some() {
            let key = (before.at, slot);
            let rank = self
                .alarms
                .slots()
                .binary_search_by_key(&key, |&s| if s == slot { key } else { self.alarm_key(s) });
            debug_assert!(rank.is_ok(), "missing original peer alarm");
            if let Ok(rank) = rank {
                self.alarms.remove(rank);
            }
        }
        if let Some(at) = after.at {
            let rank = self
                .alarms
                .slots()
                .partition_point(|&s| self.alarm_key(s) < (Some(at), slot));
            self.alarms.insert(rank, slot);
        }
    }

    pub(super) fn unscheduled(&self) -> Option<Slot> {
        self.schedule.first()
    }

    pub(super) fn sign_from(&self, cursor: usize) -> Option<Slot> {
        self.sign.from(cursor)
    }

    pub(super) fn send_from(&self, cursor: usize) -> Option<Slot> {
        self.send.from(cursor)
    }

    pub(super) const fn has_send(&self) -> bool {
        self.send.len != 0
    }

    pub(super) fn admit_next<T, E: From<Error>>(
        &mut self,
        cursor: usize,
        mut admit: impl FnMut(PeerId<'i>, &Fields) -> Result<Option<T>, E>,
    ) -> Result<Option<Admitted<'i, T>>, E> {
        let mut accepted = None;
        for slot in self.send.rotating(cursor) {
            let peer = self.rows[slot.index()].as_mut().ok_or(Error::Stale)?;
            let output = peer
                .output
                .as_mut()
                .filter(|output| output.phase == Phase::ToSend)
                .ok_or(Error::Stale)?;
            if let Some(receipt) = admit(peer.id, &output.frame)? {
                output.phase = Phase::Sending { admitted: true };
                accepted = Some(Admitted {
                    id: TransmissionId::new(output.id, peer.id, output.epoch),
                    receipt,
                    hops: output.frame.hops,
                });
                break;
            }
        }
        if let Some(accepted) = &accepted {
            // The accepted admission changed only this row's ready-send membership.
            self.send.set(accepted.id.peer().slot, false);
        }
        Ok(accepted)
    }

    pub(super) fn earliest(&self, cursor: usize) -> Option<Alarm<'i>> {
        let first = self.alarms.first()?;
        let original = self.get(first)?;
        let earliest = original.alarm?;
        let slots = self.alarms.slots();
        if slots.len() == 1 || first.index() >= cursor || cursor >= P {
            return Some(earliest.lease(original.id));
        }
        // The first deadline wins; rotate only within that deadline's peers.
        let at = Some(earliest.at);
        let rank =
            slots.partition_point(|&slot| (self.alarm_key(slot).0, slot.index()) < (at, cursor));
        let peer = slots
            .get(rank)
            .and_then(|&slot| self.get(slot))
            .filter(|peer| peer.alarm.is_some_and(|alarm| alarm.at == earliest.at))
            .unwrap_or(original);
        Some(peer.alarm?.lease(peer.id))
    }
}
