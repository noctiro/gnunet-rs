//! Owns scheduled GAP retries and the slots held by original query writes.

use gnunet_fs::gap::Retry;
use gnunet_resources::{PackedSlot, PackedSlots, try_reserve_bounded, try_reserve_bounded_heap};
use gnunet_types::Error;
use std::{cmp::Reverse, collections::BinaryHeap};

/// A live slot held until this send can produce its next retry or retires.
pub(super) struct Reservation(PackedSlot);

pub(super) struct Queue<'g> {
    // None belongs to an original send. Only scheduled rows have an index.
    rows: PackedSlots<Option<Retry<'g>>>,
    waiting: BinaryHeap<Reverse<(u64, PackedSlot)>>,
    ready: Vec<PackedSlot>,
    pub(super) consecutive: u8,
    last_clock_us: u64,
}

impl<'g> Queue<'g> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            waiting: BinaryHeap::new(),
            ready: Vec::new(),
            consecutive: 0,
            last_clock_us: 0,
        })
    }

    pub(super) fn full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn reserve(&mut self) -> Result<Reservation, Error> {
        if self.full() {
            return Err(Error::Capacity);
        }
        let len = self.rows.len() + 1;
        let limit = self.rows.limit();
        // Any admitted row can move to either index when the clock changes.
        let waiting = len - self.waiting.len();
        let ready = len - self.ready.len();
        try_reserve_bounded_heap(&mut self.waiting, limit, waiting)?;
        try_reserve_bounded(&mut self.ready, limit, ready)?;
        Ok(Reservation(self.rows.reserve_entry()?.insert(None)))
    }

    pub(super) fn settle(&mut self, reservation: Reservation, retry: Option<Retry<'g>>) {
        let Reservation(slot) = reservation;
        if let Some(retry) = retry {
            let row = self.rows.get_mut(slot);
            debug_assert!(
                row.as_ref().is_some_and(|r| r.is_none()),
                "an original send must retain its unused retry slot"
            );
            if let Some(row) = row {
                let at = retry.ready_at();
                *row = Some(retry);
                self.waiting.push(Reverse((at, slot)));
            }
        } else {
            self.rows.remove_retaining_initial_capacity(slot);
            self.release_idle_indices();
        }
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        self.waiting.peek().map(|Reverse((at, _))| *at)
    }

    fn item<'rows>(
        rows: &'rows PackedSlots<Option<Retry<'g>>>,
        slot: PackedSlot,
    ) -> Option<&'rows Retry<'g>> {
        let retry = rows.get(slot).and_then(Option::as_ref);
        debug_assert!(
            retry.is_some(),
            "each scheduled index identifies a live retry"
        );
        retry
    }

    pub(super) fn promote(&mut self, now: u64) {
        if now < self.last_clock_us {
            self.ready.retain(|&slot| {
                let Some(at) = Self::item(&self.rows, slot).map(Retry::ready_at) else {
                    return false;
                };
                if at <= now {
                    return true;
                }
                self.waiting.push(Reverse((at, slot)));
                false
            });
        }
        self.last_clock_us = now;
        let previous = self.ready.len();
        while let Some(&Reverse((at, slot))) = self.waiting.peek() {
            if at > now {
                break;
            }
            self.waiting.pop();
            self.ready.push(slot);
        }
        if self.ready.len() > previous {
            self.ready.sort_unstable_by_key(|&slot| {
                Self::item(&self.rows, slot).map(|retry| {
                    (
                        Reverse(retry.weight()),
                        retry.ready_at(),
                        retry.route().value(),
                        retry.neighbor().value(),
                    )
                })
            });
        }
    }

    pub(super) fn first_zero(&self) -> usize {
        self.ready.partition_point(|&slot| {
            Self::item(&self.rows, slot).is_some_and(|r| !r.weight().is_zero())
        })
    }

    pub(super) fn ready(&self, index: usize) -> Option<&Retry<'g>> {
        self.ready
            .get(index)
            .and_then(|&slot| Self::item(&self.rows, slot))
    }

    pub(super) fn take_ready(&mut self, index: usize) -> Result<(Reservation, Retry<'g>), Error> {
        let slot = self.ready.remove(index);
        let retry = self
            .rows
            .get_mut(slot)
            .and_then(Option::take)
            .ok_or(Error::StaleGeneration)?;
        Ok((Reservation(slot), retry))
    }

    pub(super) fn discard_ready(&mut self, index: usize) {
        let slot = self.ready.remove(index);
        self.settle(Reservation(slot), None);
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Retry<'g>) -> bool) {
        let mut keep_slot = |slot| {
            if Self::item(&self.rows, slot).is_some_and(&mut keep) {
                return true;
            }
            self.rows.remove_retaining_initial_capacity(slot);
            false
        };
        self.waiting.retain(|&Reverse((_, slot))| keep_slot(slot));
        self.ready.retain(|&slot| keep_slot(slot));
        self.release_idle_indices();
    }

    pub(super) fn clear(&mut self) {
        self.retain(|_| false);
        self.consecutive = 0;
        self.last_clock_us = 0;
    }

    fn release_idle_indices(&mut self) {
        const REUSE_ROWS: usize = 4;
        // No scheduled row or outstanding send needs this capacity anymore.
        if self.rows.is_empty() {
            if self.waiting.capacity() > REUSE_ROWS {
                self.waiting = BinaryHeap::new();
            }
            if self.ready.capacity() > REUSE_ROWS {
                self.ready = Vec::new();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Queue, Retry};
    use gnunet_fs::gap::{self, Entropy, Neighbor, NeighborSlot, PathSlot, RouteSlot, Router};
    use gnunet_wire::official::fs::BlockType;

    struct Sample(u32);

    impl Entropy for Sample {
        fn uniform(&mut self, upper: u32) -> Result<u32, Error> {
            Ok(self.0.min(upper.checked_sub(1).ok_or(Error::InvalidInput)?))
        }
    }

    fn planned<'id>(
        router: &mut Router<'id, '_, '_>,
        peer: Neighbor<'id>,
        tag: u8,
        jitter: u32,
    ) -> Result<Retry<'id>, Error> {
        let query = gap::Selection::new(BlockType::DBLOCK, [tag; 64])?;
        let route = router
            .start(
                gap::LocalQuery {
                    selection: &query,
                    tag: u64::from(tag),
                    anonymity: 1,
                    priority: 0,
                    ttl_seconds: 30,
                },
                0,
            )?
            .route;
        let job = router.next_lookup().ok_or(Error::NotFound)?;
        router.source_finished(job.route, None)?;
        let tx = router.prepare_query(route, peer, 0, &mut Sample(0))?;
        router.admitted(tx)?;
        router.exposed(tx)?;
        let (_, seed) = router.written_for_forwarding(tx)?;
        router
            .schedule_retry(seed.ok_or(Error::NotFound)?, 0, &mut Sample(jitter))?
            .ok_or(Error::NotReady)
    }

    #[test]
    fn clock_rollback_restores_waiting_order_without_releasing_dispatched_slots()
    -> Result<(), Error> {
        let mut instance = gap::Instance::new();
        let mut peers = [NeighborSlot::default()];
        let mut results = [[0; 32]; 2];
        let mut routes = results.each_mut().map(|bytes| RouteSlot::new(bytes));
        let mut paths = [PathSlot::default(); 2];
        let mut wire = [0; 256];
        let mut router = Router::new(
            &mut instance,
            &mut peers,
            &mut routes,
            &mut paths,
            &mut wire,
            gap::Limits::default(),
        )?;
        let peer = router.attach([7; 32])?;
        let early = planned(&mut router, peer, 1, 0)?;
        let later = planned(&mut router, peer, 2, 1234)?;
        let (early_at, later_at) = (early.ready_at(), later.ready_at());
        let (early_route, later_route) = (early.route(), later.route());
        let mut queue = Queue::new(2)?;
        let early_slot = queue.reserve()?;
        queue.settle(early_slot, Some(early));
        let later_slot = queue.reserve()?;
        queue.settle(later_slot, Some(later));

        queue.promote(early_at);
        assert_eq!(queue.ready(0).map(Retry::route), Some(early_route));
        assert_eq!(queue.next_deadline(), Some(later_at));
        queue.promote(later_at);
        assert_eq!(queue.ready(0).map(Retry::route), Some(later_route));
        assert_eq!(
            queue.ready(queue.first_zero()).map(Retry::route),
            Some(early_route)
        );

        queue.promote(early_at);
        assert_eq!(queue.next_deadline(), Some(later_at));
        assert_eq!(queue.ready(0).map(Retry::route), Some(early_route));
        let (slot, taken) = queue.take_ready(0)?;
        assert!(matches!(queue.reserve(), Err(Error::Capacity)));
        queue.clear();
        assert!(queue.ready(0).is_none());
        assert_eq!(queue.next_deadline(), None);
        queue.settle(slot, Some(taken));
        assert_eq!(queue.next_deadline(), Some(early_at));
        queue.promote(early_at);
        assert_eq!(queue.ready(0).map(Retry::route), Some(early_route));
        let (slot, _) = queue.take_ready(0)?;
        queue.settle(slot, None);
        assert!(!queue.full());
        assert!(queue.ready(0).is_none());
        Ok(())
    }
}
