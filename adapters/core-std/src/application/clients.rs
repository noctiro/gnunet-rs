//! Client roles and ordered indexes for notifications and SEND_READY.

use super::{
    outbox::{Outbox, TrafficFanout},
    reservations::{Budget, Reservations},
    subscriptions::{Routes, Subscription, View},
};
use crate::{
    Limits,
    client_io::ready::{Notifier, ReadyClients, Registration},
};
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame,
    core::{self, ClassOrder, Direction, MessageTypes, PeerId, Response},
};
use std::collections::{BTreeMap, btree_map::Entry};

enum Role {
    New,
    Monitor,
    Application(Subscription),
}

pub(super) struct Client {
    role: Role,
    pub(super) requests: Reservations,
    pub(super) outbox: Outbox,
}

impl Client {
    fn new(link: Notifier) -> Self {
        Self {
            role: Role::New,
            requests: Reservations::default(),
            outbox: Outbox::new(link),
        }
    }

    pub(super) fn is_application(&self) -> bool {
        matches!(self.role, Role::Application(_))
    }

    pub(super) fn is_monitor(&self) -> bool {
        matches!(self.role, Role::Monitor)
    }

    pub(super) fn retire(&mut self, budget: &mut Budget) {
        self.requests.retire(budget);
        self.outbox.schedule_link();
    }

    fn grant_floor(&self, limits: Limits) -> Option<u16> {
        self.requests
            .minimum_waiting_size()
            .filter(|_| self.outbox.fits(core::PEER_LEN, limits))
    }
}

struct Candidate {
    id: u64,
    minimum: u16,
}

#[derive(Default)]
struct Grants(Vec<Candidate>);

impl Grants {
    fn update(&mut self, id: u64, before: Option<u16>, after: Option<u16>) {
        if before == after {
            return;
        }
        match (self.0.binary_search_by_key(&id, |row| row.id), after) {
            (Ok(index), Some(minimum)) => self.0[index].minimum = minimum,
            (Err(index), Some(minimum)) => self.0.insert(index, Candidate { id, minimum }),
            (Ok(index), None) => {
                self.0.remove(index);
            }
            (Err(_), None) => {}
        }
    }
}

/// Reconcile eligibility whenever a request or output mutation finishes.
pub(super) struct Edit<'a> {
    client: &'a mut Client,
    grants: &'a mut Grants,
    id: u64,
    limits: Limits,
    before: Option<u16>,
}

impl Edit<'_> {
    pub(super) fn client(&mut self) -> &mut Client {
        self.client
    }
}

impl Drop for Edit<'_> {
    fn drop(&mut self) {
        self.grants
            .update(self.id, self.before, self.client.grant_floor(self.limits));
    }
}

#[derive(Default)]
pub(super) struct Clients {
    entries: BTreeMap<u64, Client>,
    grants: Grants,
    routes: Routes,
    ready: ReadyClients,
}

impl Clients {
    pub(super) fn attach(&mut self, id: u64, limit: usize) -> Result<Registration, Error> {
        let live = self.entries.len();
        if live >= limit {
            return Err(Error::Capacity);
        }
        if self.entries.contains_key(&id) {
            return Err(Error::Conflict);
        }
        // A writable client can enter the index as it drains its outbox.
        // Reserve that slot here so eligibility changes never allocate.
        self.grants
            .0
            .try_reserve(live + 1 - self.grants.0.len())
            .map_err(|_| Error::Capacity)?;
        let registration = self.ready.register(id, limit)?;
        self.entries
            .insert(id, Client::new(registration.notifier()));
        Ok(registration)
    }

    pub(super) const fn ready(&self) -> &ReadyClients {
        &self.ready
    }

    pub(super) fn get(&self, id: u64) -> Option<&Client> {
        self.entries.get(&id)
    }

    pub(super) fn initialize(
        &mut self,
        id: u64,
        options: u32,
        types: MessageTypes<'_>,
    ) -> Result<&mut Client, Error> {
        let client = self.entries.get_mut(&id).ok_or(Error::Stale)?;
        if !matches!(client.role, Role::New) {
            return Err(Error::Malformed);
        }
        let subscription = Subscription::new(options, types)?;
        self.routes.add(id, &subscription)?;
        client.role = Role::Application(subscription);
        Ok(client)
    }

    pub(super) fn monitor(&mut self, id: u64) -> Result<&mut Client, Error> {
        let client = self.entries.get_mut(&id).ok_or(Error::Stale)?;
        if !matches!(client.role, Role::New) {
            return Err(Error::Malformed);
        }
        self.routes.add_monitor(id)?;
        client.role = Role::Monitor;
        Ok(client)
    }

    pub(super) fn edit(&mut self, id: u64, limits: Limits) -> Option<Edit<'_>> {
        let client = self.entries.get_mut(&id)?;
        Some(Edit {
            before: client.grant_floor(limits),
            client,
            grants: &mut self.grants,
            id,
            limits,
        })
    }

    pub(super) fn remove(&mut self, id: u64, limits: Limits) -> Option<Client> {
        let client = self.entries.remove(&id)?;
        self.grants.update(id, client.grant_floor(limits), None);
        self.routes.remove(id);
        Some(client)
    }

    pub(super) fn retain(
        &mut self,
        limits: Limits,
        mut keep: impl FnMut(u64, &mut Client) -> bool,
    ) {
        self.entries.retain(|&id, client| {
            let before = client.grant_floor(limits);
            let retained = keep(id, client);
            let after = if retained {
                client.grant_floor(limits)
            } else {
                self.routes.remove(id);
                None
            };
            self.grants.update(id, before, after);
            retained
        });
    }

    pub(super) fn notify_monitors(
        &mut self,
        response: Response<'_>,
        order: ClassOrder,
        limits: Limits,
    ) {
        self.routes.retain_monitors(|id| {
            let Entry::Occupied(mut entry) = self.entries.entry(id) else {
                return false;
            };
            let outbox = &mut entry.get_mut().outbox;
            if outbox.emit(response, order, limits).is_ok() {
                return true;
            }
            // The monitor owns no SEND claims or traffic subscriptions.
            outbox.schedule_link();
            drop(entry.remove());
            false
        });
    }

    pub(super) fn has_traffic_recipients(&self, direction: Direction) -> bool {
        self.routes.has_recipients(direction)
    }

    pub(super) fn traffic(
        &mut self,
        direction: Direction,
        peer: PeerId,
        frame: Frame<'_>,
        limits: Limits,
        mut retire: impl FnMut(u64, &mut Client),
    ) {
        let kind = frame.header().message_type().value();
        let audience = self.routes.recipients(direction, kind, |id| {
            let Role::Application(subscription) = &self.entries.get(&id)?.role else {
                return None;
            };
            subscription.inbound(kind)
        });
        let recipients = audience.recipients();
        if recipients.is_empty() {
            return;
        }
        let mut traffic = TrafficFanout::new(direction, peer, frame);
        let (mut full, mut header) = audience.sharing_candidates();
        if full || header {
            for &recipient in recipients {
                let pending = match recipient.view {
                    View::Full => &mut full,
                    View::Header => &mut header,
                };
                if *pending && let Some(client) = self.entries.get(&recipient.id) {
                    let fanout = traffic.view(recipient.view);
                    fanout.consider(&client.outbox, limits);
                    *pending = !fanout.sharing_planned();
                }
                if !full && !header {
                    break;
                }
            }
        }
        self.routes.retain_recipients(direction, |recipient| {
            let id = recipient.id;
            let Entry::Occupied(mut entry) = self.entries.entry(id) else {
                return false;
            };
            let client = entry.get_mut();
            let before = client.grant_floor(limits);
            if traffic
                .view(recipient.view)
                .emit(&mut client.outbox, limits)
                .is_err()
            {
                retire(id, client);
                self.grants.update(id, before, None);
                drop(entry.remove());
                return false;
            }
            self.grants.update(id, before, client.grant_floor(limits));
            true
        });
    }

    pub(super) fn solicit(&mut self, budget: &mut Budget, order: ClassOrder, limits: Limits) {
        if !budget.begin_retry() {
            return;
        }
        // The index stays in client ID order as the budget falls. Each
        // client visits its own affordable claims in peer ID order.
        self.grants.0.retain_mut(|row| {
            if !budget.can_afford(row.minimum) {
                return true;
            }
            let Some(client) = self.entries.get_mut(&row.id) else {
                return false;
            };
            client
                .requests
                .solicit(budget, |reply| client.outbox.emit(reply, order, limits));
            let Some(minimum) = client.grant_floor(limits) else {
                return false;
            };
            row.minimum = minimum;
            true
        });
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.grants = Grants::default();
        self.routes = Routes::default();
    }
}
