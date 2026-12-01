//! Newest-first metric subscriptions with direct connection ownership.

use super::{
    ClientId, Selector, Statistics,
    slots::{Cell, Slot},
};
use gnunet_types::{Error, GenerationalId};

#[derive(Clone, Copy)]
pub(super) struct Watch {
    pub(super) client: ClientId,
    pub(super) wid: u32,
    metric: u32,
    previous: Option<Slot<Self>>,
    next: Option<Slot<Self>>,
    owned_next: Option<Slot<Self>>,
}

impl Cell for Watch {
    const EMPTY: Self = Self {
        client: ClientId(GenerationalId {
            index: 0,
            generation: 0,
        }),
        wid: 0,
        metric: 0,
        previous: None,
        next: None,
        owned_next: None,
    };

    fn recycled(next: Option<Slot<Self>>) -> Self {
        Self {
            next,
            ..Self::EMPTY
        }
    }

    fn next_free(&self) -> Option<Slot<Self>> {
        self.next
    }
}

pub(super) struct MetricWatches {
    pub(super) first: Option<Slot<Watch>>,
    count: u32,
}

impl MetricWatches {
    pub(super) const EMPTY: Self = Self {
        first: None,
        count: 0,
    };

    pub(super) const fn len(&self) -> usize {
        self.count as usize
    }
}

impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    /// Subscribe to an exact subsystem/name, creating an unset row if needed.
    ///
    /// The new watch receives an initial notification if the current value is
    /// nonzero. A watch-created row's first SET (including zero) reaches every
    /// watch; later SETs notify on a value change. Newer watches are notified first.
    pub fn watch(&mut self, client: ClientId, selector: Selector<'_>) -> Result<u32, Error> {
        let client_index = self.client_index(client)?;
        self.check_row_names(selector)?;
        let watch_slots = self.watches.needed(1)?;
        if watch_slots > self.limits.max_watches {
            return Err(Error::Capacity);
        }
        let wid =
            u32::try_from(self.clients[client_index].next_wid).map_err(|_| Error::Overflow)?;
        let (index, new) = match self.find_row(selector) {
            Ok(index) => (index, None),
            Err(vacant) => {
                let row = self.prepare_new_row(selector, self.next_order()?, vacant)?;
                (row.index(), Some(row))
            }
        };
        let row = match &new {
            Some(row) => &row.row,
            None => self.rows[index].as_ref().ok_or(Error::NotFound)?,
        };
        let (uid, value, persistent, first) =
            (row.uid, row.value, row.persistent, row.watches.first);
        let names = new.as_ref().map_or(0, |row| row.row.names.retained_bytes());
        let needed = [
            self.rows
                .len()
                .max(index.checked_add(1).ok_or(Error::Overflow)?),
            self.clients.len(),
            watch_slots,
            self.events.slots.needed(usize::from(value != 0))?,
        ];
        let plan = self.reserve(needed, names)?;
        self.commit_reservation(plan);
        if let Some(row) = new {
            self.order = row.row.row_order;
            self.install_row(row);
        }
        let owner = &mut self.clients[client_index];
        let slot = self.watches.insert(Watch {
            client,
            wid,
            metric: uid,
            previous: None,
            next: first,
            owned_next: owner.watches,
        });
        owner.watches = Some(slot);
        owner.next_wid += 1;
        if let Some(previous_first) = first {
            self.watches[previous_first].previous = Some(slot);
        }
        if let Some(row) = &mut self.rows[index] {
            row.watches.first = Some(slot);
            row.watches.count += 1;
        }
        if value != 0 {
            self.events.push(&mut owner.events, slot, value, persistent);
        }
        Ok(wid)
    }

    pub(super) fn notify_watches(
        &mut self,
        mut first: Option<Slot<Watch>>,
        value: u64,
        persistent: bool,
    ) {
        while let Some(slot) = first {
            let watch = self.watches[slot];
            let owner = &mut self.clients[watch.client.0.index as usize];
            self.events.push(&mut owner.events, slot, value, persistent);
            first = watch.next;
        }
    }

    /// The caller has already dropped this client's pending events, which can
    /// borrow these watches until consumed or canceled.
    pub(super) fn drop_watches(&mut self, client_index: usize) {
        let mut first = self.clients[client_index].watches.take();
        while let Some(slot) = first {
            let watch = self.watches[slot];
            if let Some(previous) = watch.previous {
                self.watches[previous].next = watch.next;
            }
            if let Some(next) = watch.next {
                self.watches[next].previous = watch.previous;
            }
            if let Some(row) = &mut self.rows[watch.metric as usize] {
                if watch.previous.is_none() {
                    row.watches.first = watch.next;
                }
                row.watches.count -= 1;
            }
            self.watches.remove(slot);
            first = watch.owned_next;
        }
    }
}
