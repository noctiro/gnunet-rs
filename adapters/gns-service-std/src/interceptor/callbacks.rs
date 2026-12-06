//! Original DNS callbacks and their independently retiring GNS queries.

use super::{Decision, Route, dns, packet};
use crate::{Bounds, QueryId};
use gnunet_resources::{PackedSlot, PackedSlots, SlotFifo, SlotLinks};
use gnunet_types::Error as Fault;
use std::{collections::HashMap, mem, num::NonZeroU64};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Delivery {
    /// The DNS client will drop the callback at its original deadline.
    Expired,
    /// A soft stop must admit a drop before the source can close.
    Drop,
    /// The DNS client owns an admitted decision until the whole write.
    Queued,
    /// The whole write or physical loss has released the original callback.
    Gone,
}

#[derive(Clone, Copy)]
pub(super) struct Query<'q> {
    id: QueryId<'q>,
    check: bool,
}

impl<'q> Query<'q> {
    pub(super) fn id(self) -> QueryId<'q> {
        self.id
    }
}

pub(super) enum QueryNotice {
    Ready,
    Retired,
}

pub(super) enum State<'q> {
    Start {
        route: Route,
        question: packet::Question,
    },
    Resolving {
        query: Query<'q>,
        question: packet::Question,
    },
    Reply(Decision),
    Ending {
        delivery: Delivery,
        retiring: Option<Query<'q>>,
    },
}

impl<'q> State<'q> {
    fn gone(&self) -> bool {
        matches!(
            self,
            Self::Ending {
                delivery: Delivery::Gone,
                ..
            }
        )
    }

    fn query(&self) -> Option<QueryId<'q>> {
        match self {
            Self::Resolving { query, .. } => Some(query.id),
            Self::Ending { retiring, .. } => retiring.map(Query::id),
            _ => None,
        }
    }

    fn lane(&self) -> Option<Lane> {
        match self {
            Self::Start { .. } => Some(Lane::Start),
            Self::Resolving { query, .. } if query.check => Some(Lane::Reply),
            Self::Reply(_) => Some(Lane::Reply),
            Self::Ending {
                delivery, retiring, ..
            } => {
                if retiring.is_some_and(|query| query.check)
                    || (retiring.is_none() && *delivery == Delivery::Gone)
                {
                    Some(Lane::Cleanup)
                } else if *delivery == Delivery::Drop {
                    Some(Lane::Reply)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

pub(super) struct Row<'d, 'q> {
    pub(super) token: dns::Request<'d>,
    pub(super) bounds: Bounds,
    pub(super) state: State<'q>,
    cancel_error: Option<Fault>,
    links: SlotLinks<Lane>,
}

impl Row<'_, '_> {
    fn links(&mut self) -> &mut SlotLinks<Lane> {
        &mut self.links
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum Lane {
    #[default]
    Start,
    Reply,
    Blocked,
    Cleanup,
}

struct Queues {
    starts: SlotFifo<Lane>,
    replies: SlotFifo<Lane>,
    blocked: SlotFifo<Lane>,
    cleanup: SlotFifo<Lane>,
}

impl Queues {
    fn new() -> Self {
        Self {
            starts: SlotFifo::new(Lane::Start),
            replies: SlotFifo::new(Lane::Reply),
            blocked: SlotFifo::new(Lane::Blocked),
            cleanup: SlotFifo::new(Lane::Cleanup),
        }
    }

    fn lane(&mut self, lane: Lane) -> &mut SlotFifo<Lane> {
        match lane {
            Lane::Start => &mut self.starts,
            Lane::Reply => &mut self.replies,
            Lane::Blocked => &mut self.blocked,
            Lane::Cleanup => &mut self.cleanup,
        }
    }
}

pub(super) struct Callbacks<'d, 'q> {
    rows: PackedSlots<Row<'d, 'q>>,
    by_request: HashMap<NonZeroU64, PackedSlot>,
    by_query: HashMap<u32, PackedSlot>,
    queues: Queues,
    live_source: usize,
}

fn query_index(query: QueryId<'_>) -> u32 {
    query.slot().offset() as u32
}

fn reclaim_index<K: Eq + std::hash::Hash, V>(index: &mut HashMap<K, V>) {
    const WARM_INDEX: usize = 4;
    let len = index.len();
    let target = (2 * len).max(WARM_INDEX);
    if len == 0 && index.capacity() > WARM_INDEX {
        *index = HashMap::new();
    } else if len != 0 && target <= index.capacity() / 2 {
        let mut compact = HashMap::new();
        if compact.try_reserve(target).is_ok() {
            compact.extend(index.drain());
            *index = compact;
        }
    }
}

impl<'d, 'q> Callbacks<'d, 'q> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_request: HashMap::new(),
            by_query: HashMap::new(),
            queues: Queues::new(),
            live_source: 0,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn source_is_empty(&self) -> bool {
        self.live_source == 0
    }

    pub(super) fn has_starts(&self) -> bool {
        !self.queues.starts.is_empty()
    }

    pub(super) fn insert(
        &mut self,
        token: dns::Request<'d>,
        bounds: Bounds,
        state: State<'q>,
    ) -> Result<(), Fault> {
        let entry = self.rows.reserve_entry()?;
        self.by_request
            .try_reserve(1)
            .map_err(|_| Fault::Capacity)?;
        let slot = entry.insert(Row {
            token,
            bounds,
            state,
            cancel_error: None,
            links: SlotLinks::default(),
        });
        let previous = self.by_request.insert(token.sequence(), slot);
        debug_assert!(previous.is_none(), "the original DNS sequence is unique");
        self.live_source += 1;
        self.reschedule(slot);
        Ok(())
    }

    pub(super) fn request(&self, token: dns::Request<'d>) -> Option<PackedSlot> {
        let slot = *self.by_request.get(&token.sequence())?;
        (self.rows.get(slot)?.token == token).then_some(slot)
    }

    #[expect(
        clippy::expect_used,
        reason = "the owner unlinks every live work lane before removing its row"
    )]
    pub(super) fn get(&self, slot: PackedSlot) -> &Row<'d, 'q> {
        self.rows.get(slot).expect("live DNS callback")
    }

    #[expect(
        clippy::expect_used,
        reason = "the owner unlinks every live work lane before removing its row"
    )]
    fn get_mut(&mut self, slot: PackedSlot) -> &mut Row<'d, 'q> {
        self.rows.get_mut(slot).expect("live DNS callback")
    }

    pub(super) fn start(
        &mut self,
        slot: PackedSlot,
        lookup: impl FnOnce(&Route, &packet::Question, Bounds) -> Result<QueryId<'q>, Fault>,
    ) -> Result<(), Fault> {
        self.by_query.try_reserve(1).map_err(|_| Fault::Capacity)?;
        let row = self.get_mut(slot);
        let (route, question) = match mem::replace(&mut row.state, State::Reply(Decision::Drop)) {
            State::Start { route, question } => (route, question),
            state => {
                row.state = state;
                return Err(Fault::Conflict);
            }
        };
        let id = match lookup(&route, &question, row.bounds) {
            Ok(id) => id,
            Err(error) => {
                row.state = State::Start { route, question };
                return Err(error);
            }
        };
        row.state = State::Resolving {
            query: Query { id, check: false },
            question,
        };
        let previous = self.by_query.insert(query_index(id), slot);
        debug_assert!(previous.is_none(), "one DNS callback owns the query");
        Ok(())
    }

    pub(super) fn observe_query(&mut self, id: QueryId<'q>, notice: QueryNotice) {
        let Some(&slot) = self.by_query.get(&query_index(id)) else {
            return;
        };
        let row = self.get_mut(slot);
        let query = match &mut row.state {
            State::Resolving { query, .. } if matches!(notice, QueryNotice::Ready) => query,
            State::Ending {
                retiring: Some(query),
                ..
            } => query,
            _ => return,
        };
        if query.id == id && !query.check {
            query.check = true;
            self.reschedule(slot);
        }
    }

    pub(super) fn reply(&mut self, slot: PackedSlot, decision: Decision) {
        let row = self.get_mut(slot);
        let query = row.state.query();
        row.state = State::Reply(decision);
        if let Some(query) = query {
            self.forget_query(query);
        }
        self.reschedule(slot);
    }

    pub(super) fn end(
        &mut self,
        slot: PackedSlot,
        delivery: Delivery,
        mut cancel: impl FnMut(QueryId<'q>) -> Result<(), Fault>,
    ) {
        let row = self.get_mut(slot);
        if row.state.gone() {
            return;
        }
        let retiring = match &row.state {
            State::Resolving { query, .. } => {
                if let Err(error) = cancel(query.id) {
                    row.cancel_error.get_or_insert(error);
                }
                // Cancellation without an operation can complete immediately.
                Some(Query {
                    id: query.id,
                    check: true,
                })
            }
            State::Ending { retiring, .. } => *retiring,
            _ => None,
        };
        row.state = State::Ending { delivery, retiring };
        if delivery == Delivery::Gone {
            self.live_source -= 1;
        }
        self.reschedule(slot);
    }

    pub(super) fn end_source(
        &mut self,
        delivery: Delivery,
        mut cancel: impl FnMut(QueryId<'q>) -> Result<(), Fault>,
    ) {
        let mut position = 0;
        // Ending a callback only relinks its row; retirement removes it later.
        while let Some((slot, row)) = self.rows.at(position) {
            position += 1;
            if row.state.gone() {
                continue;
            }
            if delivery == Delivery::Drop
                && matches!(
                    row.state,
                    State::Ending {
                        delivery: Delivery::Queued | Delivery::Expired,
                        ..
                    }
                )
            {
                continue;
            }
            self.end(slot, delivery, &mut cancel);
        }
    }

    pub(super) fn cancel_error(&mut self, slot: PackedSlot) -> Option<Fault> {
        let error = self.get_mut(slot).cancel_error.take()?;
        self.reschedule(slot);
        Some(error)
    }

    pub(super) fn retirement(
        &mut self,
        slot: PackedSlot,
        take: impl FnOnce(QueryId<'q>) -> Result<bool, Fault>,
    ) -> Result<Option<dns::Request<'d>>, Fault> {
        let row = self.get_mut(slot);
        let State::Ending { delivery, retiring } = &mut row.state else {
            return Err(Fault::Conflict);
        };
        let mut finished = None;
        if let Some(query) = retiring.as_mut().filter(|query| query.check) {
            if take(query.id)? {
                finished = Some(query.id);
                *retiring = None;
            } else {
                query.check = false;
            }
        }
        let retired = (*delivery == Delivery::Gone && retiring.is_none()).then_some(row.token);
        if let Some(query) = finished {
            self.forget_query(query);
        }
        if let Some(token) = retired {
            self.by_request.remove(&token.sequence());
            self.rows.remove_retaining_initial_capacity(slot);
            self.rows.reclaim_sparse_capacity();
            reclaim_index(&mut self.by_request);
        } else {
            self.reschedule(slot);
        }
        Ok(retired)
    }

    fn forget_query(&mut self, query: QueryId<'q>) {
        self.by_query.remove(&query_index(query));
        reclaim_index(&mut self.by_query);
    }

    pub(super) fn next(&mut self, lane: Lane) -> Option<PackedSlot> {
        self.queues.lane(lane).pop(&mut self.rows, Row::links)
    }

    pub(super) fn release_output(&mut self) {
        while let Some(slot) = self.next(Lane::Blocked) {
            self.schedule(slot, Some(Lane::Reply));
        }
    }

    pub(super) fn block_output(&mut self, slot: PackedSlot) {
        self.schedule(slot, Some(Lane::Blocked));
    }

    pub(super) fn reschedule(&mut self, slot: PackedSlot) {
        let row = self.get(slot);
        let lane = if row.cancel_error.is_some() {
            Some(Lane::Cleanup)
        } else {
            row.state.lane()
        };
        self.schedule(slot, lane);
    }

    fn schedule(&mut self, slot: PackedSlot, lane: Option<Lane>) {
        let old = self.get(slot).links.owner();
        if old == lane {
            return;
        }
        if let Some(old) = old {
            self.queues
                .lane(old)
                .remove(&mut self.rows, slot, Row::links);
        }
        if let Some(lane) = lane {
            self.queues
                .lane(lane)
                .schedule(&mut self.rows, slot, Row::links);
        }
    }
}
