//! Indexed phase transitions, callback ownership and deadlines in original slots.
use super::{
    Client, Delivery, Error, MAX_CLIENTS, OutputPhase, Owner, Phase, Request, RequestSlot, Row,
    types::CallbackWork,
};
use gnunet_types::slot_heap::Heap;

#[derive(Clone, Copy, Default)]
pub(super) struct Link(u32);

impl Link {
    fn at(index: usize) -> Self {
        Self(index as u32 + 1)
    }

    pub(super) fn index(self) -> Option<usize> {
        self.0.checked_sub(1).map(|index| index as usize)
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum Lane {
    #[default]
    Idle,
    Advance,
    Ready(u8),
    Sending(u8),
    Awaiting(u8),
    Close(u8),
    Cleanup,
    Resolve,
    Reply,
}

impl Lane {
    fn client(self) -> Option<u8> {
        match self {
            Self::Ready(client)
            | Self::Sending(client)
            | Self::Awaiting(client)
            | Self::Close(client) => Some(client),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Node {
    pub(super) lane: Lane,
    before: Link,
    pub(super) after: Link,
}

#[derive(Default)]
struct Chain {
    first: Link,
    last: Link,
}

impl Chain {
    fn is_empty(&self) -> bool {
        self.first.index().is_none()
    }

    fn unlink(&mut self, rows: &mut [RequestSlot<'_>], node: Node) {
        if let Some(before) = node.before.index() {
            rows[before].ready.after = node.after;
        } else {
            self.first = node.after;
        }
        if let Some(after) = node.after.index() {
            rows[after].ready.before = node.before;
        } else {
            self.last = node.before;
        }
    }

    fn append(&mut self, rows: &mut [RequestSlot<'_>], index: usize, lane: Lane) {
        let link = Link::at(index);
        rows[index].ready = Node {
            lane,
            before: self.last,
            after: Link::default(),
        };
        if let Some(last) = self.last.index() {
            rows[last].ready.after = link;
        } else {
            self.first = link;
        }
        self.last = link;
    }
}

#[derive(Default)]
pub(super) struct Callbacks {
    ready: Chain,
    sending: Chain,
    awaiting: Chain,
    close: Chain,
}

impl Callbacks {
    pub(super) fn can_prepare(&self) -> bool {
        self.sending.is_empty() && self.close.is_empty()
    }

    fn sendable(&self) -> Option<usize> {
        if !self.can_prepare() {
            return None;
        }
        self.ready.first.index()
    }

    pub(super) fn first(&self) -> Option<usize> {
        self.ready
            .first
            .index()
            .or_else(|| self.sending.first.index())
            .or_else(|| self.awaiting.first.index())
            .or_else(|| self.close.first.index())
    }

    pub(super) const fn output_heads(&self) -> [Link; 3] {
        [self.sending.first, self.awaiting.first, self.close.first]
    }

    pub(super) fn has_output(&self) -> bool {
        self.output_heads()
            .into_iter()
            .any(|link| link.index().is_some())
    }
}

#[derive(Default)]
pub(super) struct Schedule {
    advance: Chain,
    providers: [Chain; 3],
    provider_turn: usize,
    ready_clients: u64,
    closing_clients: u64,
    expiry: Heap,
    fresh: u32,
    vacant: Link,
}

const PROVIDER_LANES: [Lane; 3] = [Lane::Cleanup, Lane::Resolve, Lane::Reply];

#[derive(Default)]
struct Cursor<'id> {
    next: Option<Request<'id>>,
    last: Option<Request<'id>>,
}

/// One fair round over the original ready provider requests. The round owns
/// no effects and admits no I/O.
pub struct ProviderRound<'id> {
    cursors: [Cursor<'id>; 3],
    turn: usize,
}

fn queue<'a>(
    lane: Lane,
    schedule: &'a mut Schedule,
    apps: &'a mut [super::AppSlot],
) -> Option<&'a mut Chain> {
    match lane {
        Lane::Idle => None,
        Lane::Advance => Some(&mut schedule.advance),
        Lane::Ready(row) => Some(&mut apps[usize::from(row)].callbacks.ready),
        Lane::Sending(row) => Some(&mut apps[usize::from(row)].callbacks.sending),
        Lane::Awaiting(row) => Some(&mut apps[usize::from(row)].callbacks.awaiting),
        Lane::Close(row) => Some(&mut apps[usize::from(row)].callbacks.close),
        Lane::Cleanup => Some(&mut schedule.providers[0]),
        Lane::Resolve => Some(&mut schedule.providers[1]),
        Lane::Reply => Some(&mut schedule.providers[2]),
    }
}

impl<'id, const C: usize, const R: usize> Owner<'id, '_, C, R> {
    pub(super) fn vacant_request(&self) -> Option<usize> {
        self.schedule.vacant.index().or_else(|| {
            let index = self.schedule.fresh as usize;
            (index < self.rows.len()).then_some(index)
        })
    }

    pub(super) fn occupy_request(&mut self, index: usize) {
        debug_assert_eq!(self.vacant_request(), Some(index));
        if self.schedule.vacant.index().is_some() {
            self.schedule.vacant = core::mem::take(&mut self.rows[index].ready.after);
        } else {
            self.schedule.fresh += 1;
        }
    }

    pub(super) fn recycle_request(&mut self, index: usize) {
        let slot = &mut self.rows[index];
        debug_assert!(slot.owner.is_none() && slot.ready.lane == Lane::Idle);
        // A vacant row is on no phase or callback queue, so its link can
        // hold the next reusable request slot without a second directory.
        slot.ready.after = self.schedule.vacant;
        self.schedule.vacant = Link::at(index);
    }

    pub(super) fn client_at(&self, index: usize) -> Result<Client<'id>, Error> {
        let app = self.apps[index].owner.ok_or(Error::StaleGeneration)?;
        Ok(Client {
            scope: self.scope,
            row: index,
            serial: app.serial,
        })
    }

    fn lane(&self, row: &Row<'id>) -> Lane {
        let terminal = row.expired || row.phase == Phase::Dropped;
        match row.delivery {
            Delivery::Client(client, output) => {
                let slot = client.row as u8;
                return if terminal {
                    Lane::Close(slot)
                } else if output.phase == OutputPhase::Written {
                    Lane::Awaiting(slot)
                } else {
                    Lane::Sending(slot)
                };
            }
            Delivery::Source(_) if !terminal => return Lane::Idle,
            _ => {}
        }
        if terminal {
            return Lane::Cleanup;
        }
        match row.phase {
            Phase::Resolver => {
                return if row.resolver.is_none() {
                    Lane::Resolve
                } else {
                    Lane::Idle
                };
            }
            Phase::Output => return Lane::Reply,
            _ => {}
        }
        let mut eligible = row.eligible;
        let mut newest = 0;
        let mut lane = Lane::Advance;
        while eligible != 0 {
            let index = eligible.trailing_zeros() as usize;
            eligible &= eligible - 1;
            // The frozen bitmap can contain a vacated slot. Its replacement
            // cannot inherit participation because it is newer than the phase.
            if let Some(app) = self.apps[index].owner
                && app.serial <= row.water
                && app.serial > newest
            {
                newest = app.serial;
                lane = Lane::Ready(index as u8);
            }
        }
        lane
    }

    pub(super) fn refresh(&mut self, index: usize) {
        let old = self.rows[index].ready;
        let lane = self.rows[index]
            .owner
            .as_ref()
            .map_or(Lane::Idle, |row| self.lane(row));
        if old.lane == lane {
            return;
        }
        if let Some(chain) = queue(old.lane, &mut self.schedule, &mut self.apps) {
            chain.unlink(&mut self.rows, old);
        }
        if let Some(chain) = queue(lane, &mut self.schedule, &mut self.apps) {
            chain.append(&mut self.rows, index, lane);
        } else {
            self.rows[index].ready = Node::default();
        }
        let previous = old.lane.client();
        let current = lane.client();
        for client in previous
            .into_iter()
            .chain(current.filter(|&c| Some(c) != previous))
        {
            let callbacks = &self.apps[usize::from(client)].callbacks;
            let bit = 1u64 << client;
            self.schedule.ready_clients &= !bit;
            self.schedule.closing_clients &= !bit;
            if callbacks.sendable().is_some() {
                self.schedule.ready_clients |= bit;
            } else if !callbacks.close.is_empty() {
                self.schedule.closing_clients |= bit;
            }
        }
    }

    pub(super) fn update_expiry(&mut self, index: usize) {
        self.schedule.expiry.update(
            &mut self.rows,
            index,
            |slot| &mut slot.expiry,
            |slot, _| {
                slot.owner
                    .as_ref()
                    .filter(|row| !row.expired)
                    .map(|row| row.until)
            },
        );
    }

    pub(super) fn expiry_head(&self) -> Option<usize> {
        self.schedule.expiry.first(&self.rows, |slot| &slot.expiry)
    }

    /// One original client whose expired callback debt requires native retirement.
    #[must_use]
    pub fn expired_client(&self) -> Option<Client<'id>> {
        if self.schedule.closing_clients == 0 {
            return None;
        }
        let index = self.schedule.closing_clients.trailing_zeros() as usize;
        self.client_at(index).ok()
    }

    /// Find an original client that can accept a callback. Search from the
    /// supplied slot, wrapping once. No callback is selected or prepared.
    #[must_use]
    pub fn ready_client(&self, start: usize) -> Option<Client<'id>> {
        let start = (start % MAX_CLIENTS) as u32;
        let ready = self.schedule.ready_clients.rotate_right(start);
        if ready == 0 {
            return None;
        }
        let index = (ready.trailing_zeros() + start) % u64::BITS;
        self.client_at(index as usize).ok()
    }

    /// Snapshot one provider round. Cleanup is always selected; resolver and
    /// source work are included only when their caller can admit new effects.
    pub fn provider_round(&mut self, resolver: bool, source: bool) -> ProviderRound<'id> {
        let enabled = [true, resolver, source];
        let turn = self.schedule.provider_turn;
        if resolver || source {
            self.schedule.provider_turn = (turn + 1) % PROVIDER_LANES.len();
        }
        ProviderRound {
            cursors: core::array::from_fn(|i| {
                if !enabled[i] {
                    return Cursor::default();
                }
                let chain = &self.schedule.providers[i];
                let request = |link: Link| self.request_at(link.index()?);
                Cursor {
                    next: request(chain.first),
                    last: request(chain.last),
                }
            }),
            turn,
        }
    }

    /// Take the next original request in this round. Its exact work and native
    /// receipts still use the regular request interface. The caller may advance
    /// or retry the returned request before continuing the round; start a new
    /// round after changes to other requests.
    pub fn next_provider_request(&self, round: &mut ProviderRound<'id>) -> Option<Request<'id>> {
        for _ in PROVIDER_LANES {
            let i = round.turn;
            round.turn = (i + 1) % PROVIDER_LANES.len();
            let cursor = &mut round.cursors[i];
            let Some(request) = cursor.next.take() else {
                continue;
            };
            if self.row(request).is_err() || self.rows[request.row].ready.lane != PROVIDER_LANES[i]
            {
                continue;
            }
            if cursor.last != Some(request) {
                let next = self.rows[request.row].ready.after;
                cursor.next = next.index().and_then(|index| self.request_at(index));
            }
            return Some(request);
        }
        None
    }

    /// Advance up to `budget` requests past phases with no remaining client.
    /// Returns whether additional transitions are pending. The default path
    /// supplies no in-process POST transformer.
    pub fn advance_phases(&mut self, budget: usize) -> Result<bool, Error> {
        for _ in 0..budget {
            let Some(index) = self.schedule.advance.first.index() else {
                return Ok(false);
            };
            self.next_work(self.handle(index)?)?;
        }
        Ok(self.schedule.advance.first.index().is_some())
    }

    /// Select work for an original MQ without walking other requests. Expired
    /// callback debt requires closing the MQ before sending another callback.
    /// One frame can be in flight; a complete write releases its send slot.
    pub fn next_callback(
        &mut self,
        client: Client<'id>,
    ) -> Result<Option<CallbackWork<'id>>, Error> {
        self.app(client)?;
        let callbacks = &self.apps[client.row].callbacks;
        if callbacks.close.first.index().is_some() {
            return Ok(Some(CallbackWork::Close));
        }
        let Some(index) = callbacks.sendable() else {
            return Ok(None);
        };
        let request = self.handle(index)?;
        self.row_mut(request)?.delivery = Delivery::Selected(client);
        Ok(Some(CallbackWork::Send(request)))
    }
}
