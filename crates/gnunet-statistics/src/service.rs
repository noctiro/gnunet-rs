use crate::storage::{Growth, Names, Table};
mod notifications;
mod rows;
mod slots;
#[cfg(feature = "alloc")]
mod snapshot;
mod watches;
use crate::{PERSIST_BIT, Reply, Request, SET_PERSISTENT, SET_RELATIVE, Selector, Set, Statistic};
use gnunet_types::{Error, GenerationalId};
pub use notifications::Notification;
use notifications::{Notifications, Queue, Queued};
use rows::{Links, Ordered, PreparedRow, RowId};
use slots::{MAX_SLOTS, Slot, Slots};
#[cfg(feature = "alloc")]
pub use snapshot::{PersistentSnapshot, SnapshotId};
use watches::{MetricWatches, Watch};

const fn raw_uid(uid: u32, persistent: bool) -> u32 {
    uid | if persistent { PERSIST_BIT } else { 0 }
}

/// A local service connection, protected against slot reuse after disconnection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientId(GenerationalId);

impl ClientId {
    /// Resource-table identity. This conveys no network authentication.
    #[must_use]
    pub const fn resource_id(self) -> GenerationalId {
        self.0
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ClientState {
    Vacant(u32),
    Active(u32),
    Retired,
}

struct Client {
    state: ClientState,
    next_wid: u64,
    watches: Option<Slot<Watch>>,
    events: Queue,
    #[cfg(feature = "alloc")]
    snapshot_generation: u64,
    #[cfg(feature = "alloc")]
    snapshot: Option<snapshot::Active>,
}

impl Client {
    const EMPTY: Self = Self {
        state: ClientState::Vacant(0),
        next_wid: 0,
        watches: None,
        events: Queue::EMPTY,
        #[cfg(feature = "alloc")]
        snapshot_generation: 0,
        #[cfg(feature = "alloc")]
        snapshot: None,
    };
}

struct Row<const N: usize> {
    names: Names<N>,
    subsystem_len: u16,
    name_len: u16,
    links: Links,
    value: u64,
    persistent: bool,
    set: bool,
    watches: MetricWatches,
}

impl<const N: usize> Row<N> {
    fn new(selector: Selector<'_>, links: Links, allocated: bool) -> Result<Self, Error> {
        let names = Names::new(selector.subsystem, selector.name, allocated)?;
        Ok(Self {
            names,
            subsystem_len: u16::try_from(selector.subsystem.len()).map_err(|_| Error::Capacity)?,
            name_len: u16::try_from(selector.name.len()).map_err(|_| Error::Capacity)?,
            links,
            value: 0,
            persistent: false,
            set: false,
            watches: MetricWatches::EMPTY,
        })
    }
    fn selector(&self) -> Selector<'_> {
        let end = usize::from(self.subsystem_len);
        Selector {
            subsystem: &self.names[..end],
            name: &self.names[end + 1..end + 1 + usize::from(self.name_len)],
        }
    }
    fn statistic(&self) -> Statistic<'_> {
        Statistic {
            raw_uid: raw_uid(self.links.uid(), self.persistent),
            value: self.value,
            selector: self.selector(),
        }
    }
}

/// Result of a committed official SET, including the C service's overflow warning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetOutcome {
    /// Stable service-lifetime UID, without the persistence marker.
    pub uid: u32,
    /// Stored value after the operation.
    pub value: u64,
    /// Whether a value has now been explicitly established.
    ///
    /// A newly created row with a nonpositive relative delta remains unset.
    pub is_set: bool,
    /// Current persistence flag; every SET replaces the previous flag.
    pub persistent: bool,
    /// Number of WATCH_VALUE effects atomically queued by this operation.
    pub notifications: usize,
    /// A positive relative delta wrapped through `u64::MAX`.
    ///
    /// Upstream logs a failed `GNUNET_break` but still stores the wrapped value.
    /// The caller can report that diagnostic without changing protocol behavior.
    pub positive_overflow: bool,
}

/// Explicit deployment admission limits. Fixed cores derive their own table bounds.
/// Byte accounting includes the core, actual allocated table capacities and names,
/// active GET metadata and caller-reported host buffers; allocator overhead and
/// temporary unpublished reservation candidates are outside retained state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    /// Maximum global rows; live rows are never silently evicted.
    pub max_rows: usize,
    /// Combined row names including both terminal NULs; SET/VALUE must fit BE16.
    pub max_name_bytes: usize,
    /// Maximum connection slots, including permanently retired generations.
    pub max_clients: usize,
    /// Maximum simultaneous subscriptions, up to `i32::MAX`.
    pub max_watches: usize,
    /// Maximum queued, unmerged WATCH_VALUE effects, up to `i32::MAX`.
    pub max_events: usize,
    /// Maximum actually retained accounted bytes, including host-reported buffers.
    pub max_retained_bytes: usize,
}
#[cfg(feature = "alloc")]
/// Same protocol engine with initially empty, fallibly grown owned tables.
pub type AllocatedStatistics = Statistics<0, 0, 0, 0, 0>;

/// One official STATISTICS state machine with fixed or allocated private backing.
///
/// [`Self::new`] and fixed SET/WATCH state use only compile-time tables, even
/// when the allocation feature is compiled. The existing borrowed GET iterator
/// stays allocation-free; explicit alloc-only snapshot methods own metadata.
/// The allocated alias instead grows empty tables under explicit runtime limits. Stored rows survive
/// client disconnection and their immutable names are never silently evicted.
///
/// Admission reserves all names, metadata and affected notification capacity
/// before committing arithmetic, persistence, UID/WID/order or WATCH effects.
/// Allocated profiles use a sorted index of stable row IDs for SET, WATCH and
/// snapshots narrowed by subsystem, without another copy of the names.
/// The fixed profile keeps its bounded linear name lookup. Both profiles link
/// rows in service order, so a full listing visits each row once without sorting.
///
/// UID/WID, generations and ordering counters reject exhaustion without reuse.
/// Accounted bytes include actual owned capacities and caller-reported buffers,
/// but not allocator overhead, kernel storage or unpublished reservation peaks.
pub struct Statistics<
    const ROWS: usize,
    const NAME_BYTES: usize,
    const CLIENTS: usize,
    const WATCHES: usize,
    const EVENTS: usize,
> {
    rows: Table<Option<Row<NAME_BYTES>>, ROWS>,
    clients: Table<Client, CLIENTS>,
    watches: Slots<Watch, WATCHES>,
    events: Notifications<EVENTS>,
    limits: ResourceLimits,
    allocated: bool,
    names_retained: usize,
    snapshots_retained: usize,
    first_subsystem: Option<RowId>,
    external_retained: usize,
    name_index: Table<u32, 0>,
    row_count: usize,
    client_count: usize,
    client_search_start: usize,
    order: u64,
}

struct Admission<const N: usize> {
    rows: Growth<Option<Row<N>>>,
    name_index: Growth<u32>,
    clients: Growth<Client>,
    watches: Growth<Watch>,
    events: Growth<Queued>,
    needed: [usize; 4],
    names: usize,
}
impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    /// Construct empty tables. Zero capacities are valid and reject admission.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rows: Table::fixed([const { None }; R]),
            clients: Table::fixed([const { Client::EMPTY }; C]),
            watches: Slots::new(),
            events: Notifications::new(),
            limits: ResourceLimits {
                max_rows: R,
                max_name_bytes: N,
                max_clients: C,
                max_watches: if W < MAX_SLOTS { W } else { MAX_SLOTS },
                max_events: if E < MAX_SLOTS { E } else { MAX_SLOTS },
                max_retained_bytes: usize::MAX,
            },
            allocated: false,
            names_retained: 0,
            snapshots_retained: 0,
            first_subsystem: None,
            external_retained: 0,
            name_index: Table::fixed([]),
            row_count: 0,
            client_count: 0,
            client_search_start: 0,
            order: 0,
        }
    }

    /// Actual accounted retained bytes, including backing capacity and host ownership.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        [
            core::mem::size_of::<Self>(),
            self.rows.retained_bytes()?,
            self.name_index.retained_bytes()?,
            self.clients.retained_bytes()?,
            self.watches.retained_bytes()?,
            self.events.slots.retained_bytes()?,
            self.names_retained,
            self.snapshots_retained,
            self.external_retained,
        ]
        .into_iter()
        .try_fold(0usize, |sum, n| sum.checked_add(n).ok_or(Error::Overflow))
    }
    /// Borrow the explicit profile without changing protocol state.
    #[must_use]
    pub const fn limits(&self) -> ResourceLimits {
        self.limits
    }
    /// Caller-reported actual host buffer capacities. A successful increase must
    /// immediately publish those already-reserved buffers; release after drop.
    /// The same original caller restores its baseline on shutdown/cancellation.
    pub fn set_external_retained_bytes(&mut self, bytes: usize) -> Result<(), Error> {
        let current = self.retained_bytes()?;
        let proposed = current
            .checked_sub(self.external_retained)
            .and_then(|n| n.checked_add(bytes))
            .ok_or(Error::Overflow)?;
        if bytes > self.external_retained && proposed > self.limits.max_retained_bytes {
            return Err(Error::Capacity);
        }
        self.external_retained = bytes;
        Ok(())
    }
    /// Current original caller's external memory accounting baseline.
    #[must_use]
    pub const fn external_retained_bytes(&self) -> usize {
        self.external_retained
    }
    fn available_bytes(&self) -> Result<usize, Error> {
        self.limits
            .max_retained_bytes
            .checked_sub(self.retained_bytes()?)
            .ok_or(Error::Capacity)
    }
    fn reserve(&self, needed: [usize; 4], names: usize) -> Result<Admission<N>, Error> {
        if needed[0] > self.limits.max_rows
            || needed[1] > self.limits.max_clients
            || needed[2] > self.limits.max_watches
            || needed[3] > self.limits.max_events
        {
            return Err(Error::Capacity);
        }
        let remaining = self
            .available_bytes()?
            .checked_sub(names)
            .ok_or(Error::Capacity)?;
        match self.reserve_growth(needed, names, remaining, true) {
            Err(Error::Capacity) => self.reserve_growth(needed, names, remaining, false),
            result => result,
        }
    }
    fn reserve_growth(
        &self,
        needed: [usize; 4],
        names: usize,
        mut remaining: usize,
        geometric: bool,
    ) -> Result<Admission<N>, Error> {
        let rows = self
            .rows
            .prepare(needed[0], self.limits.max_rows, geometric, &mut remaining)?;
        let name_index = self.name_index.prepare(
            if self.allocated { needed[0] } else { 0 },
            self.limits.max_rows,
            geometric,
            &mut remaining,
        )?;
        let clients = self.clients.prepare(
            needed[1],
            self.limits.max_clients,
            geometric,
            &mut remaining,
        )?;
        let watches = self.watches.prepare(
            needed[2],
            self.limits.max_watches,
            geometric,
            &mut remaining,
        )?;
        let events = self.events.slots.prepare(
            needed[3],
            self.limits.max_events,
            geometric,
            &mut remaining,
        )?;
        Ok(Admission {
            rows,
            name_index,
            clients,
            watches,
            events,
            needed,
            names,
        })
    }
    fn commit_reservation(&mut self, plan: Admission<N>) {
        self.rows.commit(plan.rows, plan.needed[0], || None);
        self.name_index.commit(
            plan.name_index,
            if self.allocated { plan.needed[0] } else { 0 },
            || 0,
        );
        self.clients
            .commit(plan.clients, plan.needed[1], || Client::EMPTY);
        self.watches.commit(plan.watches, plan.needed[2]);
        self.events.slots.commit(plan.events, plan.needed[3]);
        self.names_retained += plan.names;
    }

    fn admit_effects(
        &mut self,
        new: Option<PreparedRow<N>>,
        watches: usize,
        notifications: usize,
    ) -> Result<(), Error> {
        let events = self.events.slots.needed(notifications)?;
        if new.is_none() && self.watches.prepared(watches) && self.events.slots.prepared(events) {
            return Ok(());
        }
        let rows = self
            .row_count
            .checked_add(usize::from(new.is_some()))
            .ok_or(Error::Overflow)?;
        let names = new.as_ref().map_or(0, |row| row.row.names.retained_bytes());
        let plan = self.reserve(
            [
                self.rows.len().max(rows),
                self.clients.len(),
                watches,
                events,
            ],
            names,
        )?;
        self.commit_reservation(plan);
        if let Some(row) = new {
            self.install_row(row);
        }
        Ok(())
    }
    /// Admit a local connection. The first watch on this connection has WID zero.
    pub fn connect(&mut self) -> Result<ClientId, Error> {
        let (index, generation) = self
            .clients
            .iter()
            .enumerate()
            .skip(self.client_search_start)
            .find_map(|(index, client)| match client.state {
                ClientState::Vacant(generation) => Some((index, generation)),
                ClientState::Active(_) | ClientState::Retired => None,
            })
            .unwrap_or((self.clients.len(), 0));
        let needed = self
            .clients
            .len()
            .max(index.checked_add(1).ok_or(Error::Overflow)?);
        let plan = self.reserve(
            [
                self.rows.len(),
                needed,
                self.watches.needed(0)?,
                self.events.slots.needed(0)?,
            ],
            0,
        )?;
        let wire_index = u32::try_from(index).map_err(|_| Error::Overflow)?;
        self.commit_reservation(plan);
        let client = &mut self.clients[index];
        client.state = ClientState::Active(generation);
        client.next_wid = 0;
        self.client_search_start = index + 1;
        self.client_count += 1;
        Ok(ClientId(GenerationalId {
            index: wire_index,
            generation,
        }))
    }

    fn client_index(&self, id: ClientId) -> Result<usize, Error> {
        let index = usize::try_from(id.0.index).map_err(|_| Error::StaleGeneration)?;
        match self.clients.get(index) {
            Some(client) if client.state == ClientState::Active(id.0.generation) => Ok(index),
            _ => Err(Error::StaleGeneration),
        }
    }

    fn check_row_names(&self, selector: Selector<'_>) -> Result<(), Error> {
        if selector.encoded_names_len()? > self.limits.max_name_bytes {
            return Err(Error::Capacity);
        }
        Set::encoded_len_for(selector)?;
        Ok(())
    }

    fn next_order(&self) -> Result<u64, Error> {
        self.order.checked_add(1).ok_or(Error::Overflow)
    }

    /// Apply a SET from a live connection, atomically admitting required effects.
    ///
    /// Negative relative deltas saturate at zero; positive overflow wraps as in
    /// the C handler. Unknown flag bits have no effect. Persistence is replaced
    /// even when the value is unchanged, and that alone does not notify watches.
    pub fn set(&mut self, client: ClientId, request: Set<'_>) -> Result<SetOutcome, Error> {
        self.client_index(client)?;
        self.set_inner(request)
    }

    /// Publish an absolute, nonpersistent observation from the local service owner.
    ///
    /// This uses the same row and notification admission as a client SET and
    /// consumes no client slot. On error neither the value nor its watches change.
    pub fn observe(&mut self, selector: Selector<'_>, value: u64) -> Result<SetOutcome, Error> {
        self.set_inner(Set {
            selector,
            flags: 0,
            value,
        })
    }

    fn set_inner(&mut self, request: Set<'_>) -> Result<SetOutcome, Error> {
        self.check_row_names(request.selector)?;
        let order = self.next_order()?;
        let (index, new) = match self.find_row(request.selector) {
            Ok(index) => (index, None),
            Err(vacant) => {
                let row = self.prepare_new_row(request.selector, order, vacant)?;
                (row.index(), Some(row))
            }
        };
        let existing = new.is_none();
        let row = match &new {
            Some(row) => &row.row,
            None => self.rows[index].as_ref().ok_or(Error::NotFound)?,
        };
        let relative = request.flags & SET_RELATIVE != 0;
        let delta = request.value as i64;
        let positive_overflow =
            existing && relative && delta > 0 && row.value.checked_add(request.value).is_none();
        let value = if !relative {
            request.value
        } else if delta < 0 {
            row.value.saturating_sub(delta.unsigned_abs())
        } else {
            row.value.wrapping_add(request.value)
        };
        let first = row.watches.first;
        let uid = row.links.uid();
        // Each change admits one complete batch. For an unset row, none of
        // its watchers have received a value, even when the first SET is zero.
        let notifications = if existing && (row.value != value || !row.set) {
            row.watches.len()
        } else {
            0
        };
        if new.is_some() || notifications != 0 {
            self.admit_effects(new, self.watches.needed(0)?, notifications)?;
        }
        if existing {
            self.promote(index);
            self.order = order;
        }
        let is_set = existing || !relative || delta > 0;
        let persistent = request.flags & SET_PERSISTENT != 0;
        if let Some(row) = self.rows[index].as_mut() {
            row.value = value;
            row.set = is_set;
            row.persistent = persistent;
        }
        if notifications != 0 {
            self.notify_watches(first, value, persistent);
        }
        Ok(SetOutcome {
            uid,
            value,
            is_set,
            persistent,
            notifications,
            positive_overflow,
        })
    }

    /// Enumerate matching rows in official subsystem/row list order, then END.
    ///
    /// Empty subsystem and name are independent wildcards. Unset rows are
    /// included. The immutable borrow holds a consistent view until enumeration
    /// finishes; the transport must finish or drop it before admitting mutation.
    pub fn get<'a>(
        &'a self,
        client: ClientId,
        selector: Selector<'a>,
    ) -> Result<Get<'a, N>, Error> {
        self.client_index(client)?;
        selector.encoded_len()?;
        Ok(Get {
            rows: self.matching_rows(selector),
            ended: false,
        })
    }

    /// Release the connection in time proportional to its own watches and pending effects.
    ///
    /// Stored values remain global, including rows first created by this client.
    /// Allocated tables can release sparse trailing watch slots and, once the
    /// queue drains, excess event capacity beyond a full live fan-out.
    /// The slot generation changes before reuse; stale handles cannot release a
    /// replacement connection's resources.
    pub fn disconnect(&mut self, client: ClientId) -> Result<(), Error> {
        let client_index = self.client_index(client)?;
        self.events.clear(&mut self.clients[client_index].events);
        #[cfg(feature = "alloc")]
        let before = self.watches.len();
        self.drop_watches(client_index);
        #[cfg(feature = "alloc")]
        if before != self.watches.len() {
            self.watches.reclaim(4, before - self.watches.len());
            self.events.reclaim_after_disconnect(self.watches.len());
        }
        #[cfg(feature = "alloc")]
        self.release_snapshot(client_index);
        self.clients[client_index].state = if let Some(next) = client.0.generation.checked_add(1) {
            self.client_search_start = self.client_search_start.min(client_index);
            ClientState::Vacant(next)
        } else {
            ClientState::Retired
        };
        self.client_count -= 1;
        Ok(())
    }

    /// Snapshot persistent rows as canonical absolute persistent SET messages.
    ///
    /// Concatenate each returned [`Set::encode`] frame directly. No private
    /// header, UID, watch state or connection metadata is written. This does not
    /// perform storage I/O, fsync, crash recovery or the C service's shutdown.
    #[must_use]
    pub fn persistent(&self) -> Persistent<'_, N> {
        Persistent {
            rows: self.ordered_rows(),
        }
    }

    /// Import one canonical persistent SET frame when no clients are connected.
    ///
    /// Only absolute SET with exactly SET_PERSISTENT is a canonical dump record.
    /// Each successful frame commits independently. The application bounds its
    /// input stream, handles truncated files and supplies any transactional policy.
    pub fn restore(&mut self, frame: &[u8]) -> Result<SetOutcome, Error> {
        if self.client_count != 0 {
            return Err(Error::Conflict);
        }
        let Request::Set(set) = Request::decode(frame)? else {
            return Err(Error::InvalidInput);
        };
        if set.flags != SET_PERSISTENT {
            return Err(Error::InvalidInput);
        }
        self.set_inner(set)
    }

    /// Replay one complete official SET from a database when no clients are connected.
    ///
    /// The reference file injector applies ordinary SET semantics, including
    /// relative deltas, replacement of persistence and unknown flag bits. This
    /// is intentionally broader than [`Self::restore`], which accepts only
    /// canonical records produced by [`Self::persistent`]. Framing and names
    /// are still checked, and foreign message types are rejected. Each admitted
    /// frame commits independently; a host wanting all-or-nothing loading must
    /// build a fresh candidate state and publish it only after the complete file
    /// has been validated. No file or durability operation happens here.
    pub fn replay(&mut self, frame: &[u8]) -> Result<SetOutcome, Error> {
        if self.client_count != 0 {
            return Err(Error::Conflict);
        }
        let Request::Set(set) = Request::decode(frame)? else {
            return Err(Error::InvalidInput);
        };
        self.set_inner(set)
    }

    /// Number of global statistic rows, including unset watch-created rows.
    #[must_use]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }
    /// Number of live local connections.
    #[must_use]
    pub const fn client_count(&self) -> usize {
        self.client_count
    }
    /// Number of subscriptions owned by live connections.
    #[must_use]
    pub const fn watch_count(&self) -> usize {
        self.watches.len()
    }
    /// Number of queued, unconsumed WATCH_VALUE effects.
    #[must_use]
    pub const fn notification_count_queued(&self) -> usize {
        self.events.slots.len()
    }
}

#[cfg(feature = "alloc")]
impl AllocatedStatistics {
    /// Construct empty fallible-growth tables; no maximum-sized arrays are allocated.
    pub fn with_limits(limits: ResourceLimits) -> Result<Self, Error> {
        if limits.max_rows == 0
            || !(2..=65519).contains(&limits.max_name_bytes)
            || limits.max_clients == 0
            || limits.max_clients > u32::MAX as usize
            || limits.max_watches == 0
            || limits.max_watches > MAX_SLOTS
            || limits.max_events == 0
            || limits.max_events > MAX_SLOTS
        {
            return Err(Error::InvalidInput);
        }
        let mut state = Self::new();
        state.rows = Table::allocated();
        state.name_index = Table::allocated();
        state.clients = Table::allocated();
        state.watches = Slots::allocated();
        state.events = Notifications::allocated();
        state.limits = limits;
        state.allocated = true;
        if state.retained_bytes()? > limits.max_retained_bytes {
            return Err(Error::Capacity);
        }
        Ok(state)
    }
}

impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize> Default
    for Statistics<R, N, C, W, E>
{
    fn default() -> Self {
        Self::new()
    }
}

/// A borrowed official GET enumeration that ends with exactly one END effect.
pub struct Get<'a, const NAME_BYTES: usize> {
    rows: Ordered<'a, NAME_BYTES>,
    ended: bool,
}

impl<'a, const N: usize> Iterator for Get<'a, N> {
    type Item = Reply<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        if let Some(row) = self.rows.next() {
            Some(Reply::Value(row.statistic()))
        } else {
            self.ended = true;
            Some(Reply::End)
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.ended {
            (0, Some(0))
        } else {
            (1, Some(self.rows.remaining.saturating_add(1)))
        }
    }
}
impl<const N: usize> core::iter::FusedIterator for Get<'_, N> {}

/// Borrowed persistent rows in the same order as the C service's shutdown dump.
#[derive(Clone)]
pub struct Persistent<'a, const NAME_BYTES: usize> {
    rows: Ordered<'a, NAME_BYTES>,
}

impl<'a, const N: usize> Iterator for Persistent<'a, N> {
    type Item = Set<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let row = self.rows.find(|row| row.persistent)?;
        Some(Set {
            selector: row.selector(),
            flags: SET_PERSISTENT,
            value: row.value,
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.rows.remaining))
    }
}
impl<const N: usize> core::iter::FusedIterator for Persistent<'_, N> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_search_reuses_lowest_open_slot_but_never_wraps_a_generation() -> Result<(), Error> {
        let mut service = Statistics::<0, 0, 4, 0, 0>::new();
        service.clients[1].state = ClientState::Vacant(u32::MAX);
        let first = service.connect()?;
        let retiring = service.connect()?;
        let third = service.connect()?;
        let last = service.connect()?;
        assert_eq!(service.connect(), Err(Error::Capacity));
        service.disconnect(third)?;
        service.disconnect(retiring)?;
        service.disconnect(first)?;
        for original in [first, third] {
            let replacement = service.connect()?;
            assert_eq!(
                replacement.resource_id().index,
                original.resource_id().index
            );
            assert_ne!(replacement, original);
            assert_eq!(service.disconnect(original), Err(Error::StaleGeneration));
        }
        assert_eq!(service.disconnect(retiring), Err(Error::StaleGeneration));
        assert_eq!(service.connect(), Err(Error::Capacity));
        service.disconnect(last)?;
        assert_eq!(
            service.connect()?.resource_id().index,
            last.resource_id().index
        );
        Ok(())
    }
}
