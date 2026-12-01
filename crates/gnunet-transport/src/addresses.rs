//! Bounded original communicator address ownership and local publication leases.
//! A publication's full write is not a PILS application acknowledgement.
use crate::{ClientId, slots};
use alloc::{sync::Arc, vec::Vec};
use gnunet_hello::{AddressSet, Limits};
use gnunet_types::Error;

mod aggregate;
use aggregate::{Aggregate, Location, NativeUri};
/// One admitted physical ADD, including a duplicate of the same wire id/bytes.
/// This private engine brand is never serialized or recovered from a cache.
#[derive(Clone, Debug)]
pub struct AddressLease {
    scope: Arc<()>,
    serial: u64,
}
impl PartialEq for AddressLease {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope) && self.serial == other.serial
    }
}
impl Eq for AddressLease {}
/// One engine-branded original aggregate revision; never a wire identifier.
#[derive(Clone, Debug)]
pub struct PublicationId {
    scope: Arc<()>,
    revision: u64,
}
impl PartialEq for PublicationId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope) && self.revision == other.revision
    }
}
impl Eq for PublicationId {}
struct Entry {
    lease: AddressLease,
    owner: ClientId,
    id: u32,
    address: usize,
    network: u32,
    validity: u64,
}
/// Original still-owned local address, including its unchanged lifetime hint.
#[non_exhaustive]
pub struct LocalAddress<'a> {
    original: &'a Entry,
    aggregate: &'a Aggregate,
    /// Original admitted ADD, distinct even when all its wire fields repeat.
    pub lease: &'a AddressLease,
    /// Original physical communicator.
    pub owner: &'a ClientId,
    /// Official local address identifier.
    pub id: u32,
    /// Original native human-readable bytes.
    pub address: &'a [u8],
    /// Checked corresponding HELLO URI.
    pub uri: &'a [u8],
    /// Original network hint.
    pub network: u32,
    /// Original relative expected lifetime; ownership ends on delete/EOF.
    pub validity: u64,
}
impl LocalAddress<'_> {
    pub(crate) fn is_original(&self) -> bool {
        let Some((native, uri)) = self.aggregate.views(self.original.address) else {
            return false;
        };
        self.original.lease == *self.lease
            && self.original.owner == *self.owner
            && self.original.id == self.id
            && native == self.address
            && uri == self.uri
            && self.original.network == self.network
            && self.original.validity == self.validity
    }
}
/// Borrowed current aggregate. Admission must copy its original bytes before claim.
pub struct Publication<'a> {
    id: PublicationId,
    entries: &'a [Entry],
    aggregate: &'a Aggregate,
}
impl Publication<'_> {
    /// Original revision, distinct from a future replacement.
    pub fn id(&self) -> &PublicationId {
        &self.id
    }
    /// All currently owned original records. Duplicate wire IDs are legal on their
    /// original MQ; the normal reference library currently transmits aid0 on add.
    pub fn records(&self) -> impl Iterator<Item = LocalAddress<'_>> {
        records(self.entries, self.aggregate)
    }
    /// Number of admitted ADDs, including duplicates of the same URI.
    pub const fn record_count(&self) -> usize {
        self.entries.len()
    }
    /// Whether the exact original ADD is part of this snapshot.
    pub fn owns(&self, lease: &AddressLease) -> bool {
        contains(self.entries, &self.id.scope, lease)
    }
    /// Unique current URIs in canonical order. Each URI remains until its last ADD ends.
    pub fn uris(&self) -> impl Iterator<Item = &[u8]> {
        self.aggregate.uris()
    }

    /// Check output limits and borrow the canonical set for HELLO or PILS encoding.
    ///
    /// # Errors
    /// Rejects a set beyond the caller's address count or byte limit.
    pub fn addresses(&self, limits: Limits) -> Result<AddressSet<'_>, Error> {
        AddressSet::from_canonical(self.aggregate.packed(), limits)
    }
}
/// One original complete ADD consumed with a visible local resource refusal.
/// No wire acknowledgement or remote delivery is implied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressRejection {
    /// Original physical communicator owner, never a replacement.
    pub client: ClientId,
    /// Original communicator address id, including valid duplicate zero ids.
    pub address_id: u32,
    /// Local quota/allocation refusal; the accepted set is unchanged.
    pub reason: Error,
}

/// Safe serialized URI-byte bound, including each NUL, for the owned book.
/// A native address has n>=2 bytes (`a-` is the shortest valid form), its URI
/// has n+2, so the book charges2n+2 and serialization usesn+3. For k records,
/// k<=min(maximum_records,maximum_owned_bytes/6) and bytes<=floor(budget/2)+2k.
/// Deduplication can only reduce this bound; no live address is truncated.
pub fn maximum_serialized_bytes(
    maximum_records: usize,
    maximum_owned_bytes: usize,
) -> Result<usize, Error> {
    let records = maximum_records.min(maximum_owned_bytes / 6);
    if records == 0 {
        return Ok(0);
    }
    (maximum_owned_bytes / 2)
        .checked_add(records.checked_mul(2).ok_or(Error::Capacity)?)
        .ok_or(Error::Capacity)
}

pub(crate) struct Book {
    scope: Arc<()>,
    // In admission order, which also sorts by lease serial. Removals keep that order.
    entries: Vec<Entry>,
    aggregate: Aggregate,
    maximum: usize,
    bytes: usize,
    maximum_bytes: usize,
    revision: u64,
    settled: u64,
    inflight: Option<u64>,
    poisoned: bool,
    last_lease: u64,
}
impl Book {
    pub(crate) fn new(scope: Arc<()>, maximum: usize, maximum_bytes: usize) -> Result<Self, Error> {
        slots::check_limit::<Entry>(maximum)?;
        Ok(Self {
            scope,
            entries: Vec::new(),
            aggregate: Aggregate::new(maximum, maximum_serialized_bytes(maximum, maximum_bytes)?)?,
            maximum,
            bytes: 0,
            maximum_bytes,
            revision: 0,
            settled: 0,
            inflight: None,
            poisoned: false,
            last_lease: 0,
        })
    }
    pub(crate) fn add(
        &mut self,
        owner: &ClientId,
        id: u32,
        native: &[u8],
        network: u32,
        validity: u64,
    ) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Capacity);
        }
        let native = NativeUri::decode(native)?;
        let charge = native.charge()?;
        let bytes = self.bytes.checked_add(charge).ok_or(Error::Capacity)?;
        if self.entries.len() == self.maximum || bytes > self.maximum_bytes {
            return Err(Error::Capacity);
        }
        let location = self.aggregate.locate(native)?;
        let revision = if matches!(location, Location::Insert(_)) {
            self.revision.checked_add(1).ok_or(Error::Capacity)?
        } else {
            self.revision
        };
        let serial = self.last_lease.checked_add(1).ok_or(Error::Capacity)?;
        slots::reserve_vec(&mut self.entries, self.maximum)?;
        let address = self.aggregate.acquire(native, location)?;
        self.entries.push(Entry {
            lease: AddressLease {
                scope: self.scope.clone(),
                serial,
            },
            owner: owner.clone(),
            id,
            address,
            network,
            validity,
        });
        self.bytes = bytes;
        self.revision = revision;
        self.last_lease = serial;
        Ok(())
    }
    pub(crate) fn records(&self) -> impl Iterator<Item = LocalAddress<'_>> {
        records(&self.entries, &self.aggregate)
    }
    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }
    pub(crate) fn snapshot(&self) -> Result<Publication<'_>, Error> {
        if self.poisoned {
            return Err(Error::Capacity);
        }
        Ok(Publication {
            id: PublicationId {
                scope: self.scope.clone(),
                revision: self.revision,
            },
            entries: &self.entries,
            aggregate: &self.aggregate,
        })
    }
    pub(crate) fn contains(&self, lease: &AddressLease) -> bool {
        contains(&self.entries, &self.scope, lease)
    }
    pub(crate) fn remove(&mut self, owner: &ClientId, id: u32) {
        // The source server's head-first matching removes the newest duplicate ID.
        let Some(i) = self
            .entries
            .iter()
            .rposition(|e| e.owner == *owner && e.id == id)
        else {
            return;
        };
        let e = self.entries.remove(i);
        let last = release(&mut self.aggregate, &mut self.bytes, e.address);
        self.withdraw_unused(last);
    }
    pub(crate) fn close(&mut self, owner: &ClientId) {
        let mut changed = false;
        self.entries.retain(|e| {
            if e.owner == *owner {
                changed |= release(&mut self.aggregate, &mut self.bytes, e.address);
                false
            } else {
                true
            }
        });
        self.withdraw_unused(changed);
    }
    fn withdraw_unused(&mut self, changed: bool) {
        if changed {
            self.aggregate.sweep();
            self.changed();
        }
        slots::release_empty(&mut self.entries);
    }
    fn changed(&mut self) {
        match self.revision.checked_add(1) {
            Some(r) => self.revision = r,
            None => self.poisoned = true,
        }
    }
    pub(crate) fn matches(&self, hello: gnunet_hello::Hello<'_>) -> bool {
        self.aggregate.packed() == hello.address_bytes()
    }
    pub(crate) fn refresh(&mut self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Capacity);
        }
        self.revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub(crate) fn publication(&self) -> Result<Option<Publication<'_>>, Error> {
        if self.poisoned {
            return Err(Error::Capacity);
        }
        Ok(
            (self.inflight.is_none() && self.revision != self.settled).then(|| Publication {
                id: PublicationId {
                    scope: self.scope.clone(),
                    revision: self.revision,
                },
                entries: &self.entries,
                aggregate: &self.aggregate,
            }),
        )
    }
    pub(crate) fn claim(&mut self, id: &PublicationId) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Capacity);
        }
        if !Arc::ptr_eq(&id.scope, &self.scope)
            || id.revision != self.revision
            || self.inflight.is_some()
            || self.revision == self.settled
        {
            return Err(Error::Stale);
        }
        self.inflight = Some(id.revision);
        Ok(())
    }
    pub(crate) fn written(&mut self, id: &PublicationId) -> Result<(), Error> {
        if !Arc::ptr_eq(&id.scope, &self.scope) || self.inflight != Some(id.revision) {
            return Err(Error::Stale);
        }
        self.inflight = None;
        self.settled = id.revision;
        Ok(())
    }
}

fn contains(entries: &[Entry], scope: &Arc<()>, lease: &AddressLease) -> bool {
    Arc::ptr_eq(scope, &lease.scope)
        && entries
            .binary_search_by_key(&lease.serial, |entry| entry.lease.serial)
            .is_ok()
}

fn release(aggregate: &mut Aggregate, charged: &mut usize, slot: usize) -> bool {
    let Some((charge, last)) = aggregate.release(slot) else {
        return false;
    };
    *charged -= charge;
    last
}

fn records<'a>(
    entries: &'a [Entry],
    aggregate: &'a Aggregate,
) -> impl Iterator<Item = LocalAddress<'a>> {
    entries.iter().filter_map(|e| {
        let (address, uri) = aggregate.views(e.address)?;
        Some(LocalAddress {
            original: e,
            aggregate,
            lease: &e.lease,
            owner: &e.owner,
            id: e.id,
            address,
            uri,
            network: e.network,
            validity: e.validity,
        })
    })
}
