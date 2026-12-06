//! Caller-owned byte storage with generational spans and explicit pins.
//! Slot order is independent of byte order, so compaction does not change IDs.

mod release_batch;

use crate::storage::BoundedStorage;
use core::{num::NonZeroU32, ops::Range};
use gnunet_types::Error;
pub(crate) use release_batch::ReleaseBatch;

/// Bounded byte backing for the payload pool.
pub type ByteStorage<'a> = BoundedStorage<'a, u8>;

/// Bounded object metadata backing for the payload pool.
pub type BlobStorage<'a> = BoundedStorage<'a, BlobSlot>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PoolScope {
    epoch: u64,
    origin: usize,
}

impl PoolScope {
    pub(crate) const fn bind(self, key: BlobKey) -> BlobId {
        BlobId { scope: self, key }
    }

    pub(crate) fn key(self, id: BlobId) -> Result<BlobKey, Error> {
        if id.scope == self {
            Ok(id.key)
        } else {
            Err(Error::StaleGeneration)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Index(NonZeroU32);

impl Index {
    fn from_slot(slot: usize) -> Result<Self, Error> {
        u32::try_from(slot)
            .ok()
            .and_then(|slot| NonZeroU32::MIN.checked_add(slot))
            .map(Self)
            .ok_or(Error::Capacity)
    }

    fn slot(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

/// Generational slot identity stored only alongside the owning pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlobKey {
    index: Index,
    generation: u32,
}

/// Opaque scoped byte-object identity; never encoded in DNS or GNUnet IPC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobId {
    scope: PoolScope,
    key: BlobKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Span {
    offset: usize,
    len: usize,
}

impl Span {
    fn range(self) -> Range<usize> {
        self.offset..self.offset + self.len
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Live {
    generation: u32,
    pins: NonZeroU32,
    span: Span,
    before: Option<Index>,
    after: Option<Index>,
}

impl Live {
    fn at(self, offset: usize) -> Self {
        Self {
            span: Span {
                offset,
                ..self.span
            },
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Slot {
    Free {
        generation: u32,
        next: Option<Index>,
    },
    Live(Live),
    // The release batch holds the only mutable pool borrow until it commits or rolls back.
    LastPinReserved(Live),
    Exhausted,
}

impl Slot {
    fn linked_mut(&mut self) -> Option<&mut Live> {
        match self {
            Self::Live(live) | Self::LastPinReserved(live) => Some(live),
            Self::Free { .. } | Self::Exhausted => None,
        }
    }
}

/// One caller-owned metadata slot, independently of payload width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobSlot(Slot);

impl BlobSlot {
    /// Initial metadata for caller Vec or static slice initialization.
    pub const EMPTY: Self = Self(Slot::Free {
        generation: 0,
        next: None,
    });
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Layout {
    // Live spans are linked in allocation order, which is also byte order.
    first: Option<Index>,
    last: Option<Index>,
    free: Option<Index>,
    issued: usize,
    end: usize,
    live_bytes: usize,
    live_objects: usize,
}

impl Layout {
    fn packed(self) -> Self {
        Self {
            end: self.live_bytes,
            ..self
        }
    }

    fn reclaim(&mut self, index: Index, generation: u32) -> BlobSlot {
        BlobSlot(match generation.checked_add(1) {
            Some(generation) => Slot::Free {
                generation,
                next: self.free.replace(index),
            },
            None => Slot::Exhausted,
        })
    }

    fn unlink(&mut self, live: Live, previous_end: usize) {
        if live.before.is_none() {
            self.first = live.after;
        }
        if live.after.is_none() {
            self.last = live.before;
            self.end = previous_end;
        }
        self.live_bytes -= live.span.len;
        self.live_objects -= 1;
    }
}

struct ReleaseEdit {
    index: Index,
    slot: BlobSlot,
    links: [Option<(Index, Slot)>; 2],
}

impl ReleaseEdit {
    fn prepare(
        layout: &mut Layout,
        index: Index,
        live: Live,
        mut read: impl FnMut(Index) -> Option<Slot>,
    ) -> Result<Self, Error> {
        let mut links = [None; 2];
        let slot = if let Some(pins) = NonZeroU32::new(live.pins.get() - 1) {
            BlobSlot(Slot::Live(Live { pins, ..live }))
        } else {
            let previous_end = if let Some(before) = live.before {
                let mut slot = read(before).ok_or(Error::Malformed)?;
                let link = slot.linked_mut().ok_or(Error::Malformed)?;
                link.after = live.after;
                let end = link.span.range().end;
                links[0] = Some((before, slot));
                end
            } else {
                0
            };
            if let Some(after) = live.after {
                let mut slot = read(after).ok_or(Error::Malformed)?;
                slot.linked_mut().ok_or(Error::Malformed)?.before = live.before;
                links[1] = Some((after, slot));
            }
            layout.unlink(live, previous_end);
            layout.reclaim(index, live.generation)
        };
        Ok(Self { index, slot, links })
    }

    fn slot(&self, index: Index) -> Option<Slot> {
        if self.index == index {
            return Some(self.slot.0);
        }
        self.links
            .iter()
            .flatten()
            .find_map(|&(at, slot)| (at == index).then_some(slot))
    }

    fn publish(self, slots: &mut [BlobSlot]) {
        for (index, link) in self.links.into_iter().flatten() {
            slots[index.slot()] = BlobSlot(link);
        }
        slots[self.index.slot()] = self.slot;
    }
}

/// Borrowed, bounded pool. Caller supplies metadata, byte backing and a
/// nonreused logical instance epoch.
pub struct BytePool<'a> {
    scope: PoolScope,
    slots: BlobStorage<'a>,
    storage: ByteStorage<'a>,
    layout: Layout,
}

/// A bounded set of pin releases prepared without changing the pool.
pub(crate) struct ReservedReleases<'a, 'storage, const N: usize> {
    pool: &'a mut BytePool<'storage>,
    layout: Layout,
    edits: [Option<ReleaseEdit>; N],
}

impl<const N: usize> ReservedReleases<'_, '_, N> {
    fn view(&self) -> &BytePool<'_> {
        self.pool
    }

    pub(crate) fn publish(self) {
        let slots = self.pool.slots.as_mut_slice();
        for edit in self.edits.into_iter().flatten() {
            edit.publish(slots);
        }
        self.pool.layout = self.layout;
    }
}

/// Writable space for one unpublished blob. Abandoning it leaves the pool's
/// pins and generations unchanged, even if reservation compacted its bytes.
pub(crate) struct ReservedBlob<'a> {
    id: BlobId,
    next_free: Option<Index>,
    slot: &'a mut BlobSlot,
    previous_after: Option<&'a mut Option<Index>>,
    layout: &'a mut Layout,
    bytes: &'a mut [u8],
}

impl ReservedBlob<'_> {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes
    }

    pub(crate) fn publish(self) -> BlobId {
        self.id.scope.bind(self.publish_key())
    }

    fn publish_key(self) -> BlobKey {
        let BlobKey { index, generation } = self.id.key;
        let span = Span {
            offset: self.layout.end,
            len: self.bytes.len(),
        };
        let before = self.layout.last;
        if let Some(after) = self.previous_after {
            *after = Some(index);
        } else {
            self.layout.first = Some(index);
        }
        self.layout.issued += usize::from(self.layout.free.is_none());
        self.layout.free = self.next_free;
        *self.slot = BlobSlot(Slot::Live(Live {
            generation,
            pins: NonZeroU32::MIN,
            span,
            before,
            after: None,
        }));
        self.layout.last = Some(index);
        self.layout.end = span.range().end;
        self.layout.live_bytes += span.len;
        self.layout.live_objects += 1;
        self.id.key
    }
}

/// Tentative append-only allocations. Their IDs must stay unpublished until
/// the whole batch is accepted, so abort can restore the original generations.
pub(crate) struct Append<'a, 'storage> {
    pool: &'a mut BytePool<'storage>,
    prefix: Option<Layout>,
}

impl<'storage> Append<'_, 'storage> {
    pub(crate) fn copy(&mut self, bytes: &[u8]) -> Result<BlobKey, Error> {
        self.pool.copy_key(bytes)
    }

    pub(crate) fn write(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<BlobKey, Error> {
        Ok(self.pool.reserve_write(len, encode)?.publish_key())
    }

    pub(crate) fn view(&self) -> &BytePool<'storage> {
        self.pool
    }

    /// Commit the new objects and release a previously pinned input, if any.
    pub(crate) fn publish(mut self, retired: Option<BlobId>) -> Result<(), Error> {
        self.publish_with(core::iter::empty(), [retired], |_| Ok(()))
            .map(|_| ())
    }

    /// Keep new output pins and retire input pins only once their metadata can
    /// be published. The metadata commit must leave its original state on error.
    pub(crate) fn publish_with<const N: usize, T>(
        &mut self,
        pins: impl Iterator<Item = BlobId> + Clone,
        retired: [Option<BlobId>; N],
        publish_metadata: impl FnOnce(&BytePool<'_>) -> Result<T, Error>,
    ) -> Result<(&mut BytePool<'storage>, T), Error> {
        let mut retained = 0;
        let result = (|| {
            for id in pins.clone() {
                self.pool.retain(id)?;
                retained += 1;
            }
            let retired = self.pool.reserve_releases(retired)?;
            let metadata = publish_metadata(retired.view())?;
            retired.publish();
            self.prefix = None;
            Ok(metadata)
        })();
        if result.is_err() {
            for id in pins.take(retained) {
                self.pool.release(id)?;
            }
        }
        result.map(|metadata| (&mut *self.pool, metadata))
    }
}

impl Drop for Append<'_, '_> {
    fn drop(&mut self) {
        if let Some(prefix) = self.prefix {
            let result = self.pool.restore_prefix(prefix);
            debug_assert!(result.is_ok(), "append must preserve the live prefix");
        }
    }
}

impl PartialEq for BytePool<'_> {
    fn eq(&self, other: &Self) -> bool {
        if !self.same_geometry(other)
            || self.scope != other.scope
            || self.layout.packed() != other.layout.packed()
        {
            return false;
        }
        let left = self.storage.as_slice();
        let right = other.storage.as_slice();
        let issued = self.layout.issued;
        self.slots.as_slice()[..issued]
            .iter()
            .zip(&other.slots.as_slice()[..issued])
            .all(|(a, b)| match (a.0, b.0) {
                (Slot::Live(a), Slot::Live(b)) => {
                    a == b.at(a.span.offset) && left[a.span.range()] == right[b.span.range()]
                }
                (a, b) => a == b,
            })
    }
}

impl Eq for BytePool<'_> {}

impl<'a> BytePool<'a> {
    /// Initialize an empty pool over a fixed slice.
    /// Epoch must not be reused for the same backing storage.
    pub fn new(slots: &'a mut [BlobSlot], bytes: &'a mut [u8], epoch: u64) -> Result<Self, Error> {
        Self::with_storage(BlobStorage::fixed(slots), ByteStorage::fixed(bytes), epoch)
    }

    /// Initialize an empty pool over caller-selected object and byte backing.
    /// Returns `Capacity` for empty or unaddressable backing, and
    /// `InvalidInput` for epoch zero.
    pub fn with_storage(
        slots: BlobStorage<'a>,
        mut storage: ByteStorage<'a>,
        epoch: u64,
    ) -> Result<Self, Error> {
        if slots.capacity() == 0 || slots.capacity() > u32::MAX as usize || storage.capacity() == 0
        {
            return Err(Error::Capacity);
        }
        slots.validate_capacity()?;
        storage.validate_capacity()?;
        if epoch == 0 {
            return Err(Error::InvalidInput);
        }
        let scope = PoolScope {
            epoch,
            origin: slots.origin(),
        };
        storage.reset(0);
        Ok(Self {
            scope,
            slots,
            storage,
            layout: Layout::default(),
        })
    }

    /// Logical aggregate byte capacity, independently of backing allocation.
    pub fn capacity(&self) -> usize {
        self.storage.capacity()
    }

    /// Actual live payload bytes, with shared pins counted once.
    pub const fn live_bytes(&self) -> usize {
        self.layout.live_bytes
    }

    /// Number of referenced objects, including queued and in-flight output pins.
    pub const fn live_objects(&self) -> usize {
        self.layout.live_objects
    }

    /// Number of independently available metadata identities.
    pub fn slot_capacity(&self) -> usize {
        self.slots.capacity()
    }

    /// Whether the two pools have equal logical slot and byte capacities.
    pub fn same_geometry(&self, other: &Self) -> bool {
        self.slot_capacity() == other.slot_capacity() && self.capacity() == other.capacity()
    }

    /// Whether that many new objects can coexist with every current pin.
    pub(crate) fn fits_append(&self, bytes: usize, objects: usize) -> Result<bool, Error> {
        if bytes > self.capacity() - self.layout.live_bytes {
            return Ok(false);
        }
        let mut cursor = self.layout.free;
        let unissued = self.slot_capacity() - self.layout.issued;
        for _ in unissued..objects {
            let Some(index) = cursor else {
                return Ok(false);
            };
            let Some(BlobSlot(Slot::Free { next, .. })) = self.slots.as_slice().get(index.slot())
            else {
                return Err(Error::Malformed);
            };
            cursor = *next;
        }
        Ok(true)
    }

    pub(crate) const fn scope(&self) -> PoolScope {
        self.scope
    }

    pub(crate) fn append(&mut self) -> Append<'_, 'a> {
        let prefix = Some(self.layout);
        Append { pool: self, prefix }
    }

    fn restore_prefix(&mut self, prefix: Layout) -> Result<(), Error> {
        if self.layout.live_objects == prefix.live_objects {
            return Ok(());
        }
        let slots = self.slots.as_mut_slice();
        let mut cursor = self.layout.last;
        let mut free = self.layout.free;
        // Walking the appended tail in reverse restores the free chain in the
        // order it was popped. Newly issued slots never joined that chain.
        while cursor != prefix.last {
            let index = cursor.ok_or(Error::Malformed)?;
            let slot = slots.get_mut(index.slot()).ok_or(Error::Malformed)?;
            let Slot::Live(live) = slot.0 else {
                return Err(Error::Malformed);
            };
            cursor = live.before;
            *slot = if index.slot() < prefix.issued {
                BlobSlot(Slot::Free {
                    generation: live.generation,
                    next: free.replace(index),
                })
            } else {
                BlobSlot::EMPTY
            };
        }
        let end = if let Some(tail) = prefix.last {
            let slot = slots.get_mut(tail.slot()).ok_or(Error::Malformed)?;
            let Slot::Live(live) = &mut slot.0 else {
                return Err(Error::Malformed);
            };
            live.after = None;
            live.span.range().end
        } else {
            0
        };
        self.layout = Layout { end, ..prefix };
        Ok(())
    }

    /// Copy the original scope, issued slots and live bytes into equal-capacity
    /// scratch. Packing the live spans changes no identities or pins.
    /// A mismatch or backing allocation failure returns `Capacity`.
    pub fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        if !self.same_geometry(other) {
            return Err(Error::Capacity);
        }
        let layout = other.layout.packed();
        self.slots.prepare(layout.issued, BlobSlot::EMPTY)?;
        self.storage.prepare(layout.end, 0)?;
        let dst = self.storage.as_mut_slice();
        let src = other.storage.as_slice();
        let originals = &other.slots.as_slice()[..layout.issued];
        let slots = &mut self.slots.as_mut_slice()[..layout.issued];
        slots.copy_from_slice(originals);
        if layout.end == other.layout.end {
            dst[..layout.end].copy_from_slice(&src[..layout.end]);
        } else {
            let mut end = 0;
            let mut cursor = layout.first;
            while let Some(index) = cursor {
                let Slot::Live(live) = &mut slots[index.slot()].0 else {
                    return Err(Error::Malformed);
                };
                let next = end + live.span.len;
                dst[end..next].copy_from_slice(&src[live.span.range()]);
                live.span.offset = end;
                end = next;
                cursor = live.after;
            }
        }
        self.scope = other.scope;
        self.layout = layout;
        Ok(())
    }

    fn live(&self, key: BlobKey) -> Result<Live, Error> {
        let index = key.index.slot();
        if index < self.layout.issued
            && let Slot::Live(live) = self.slots.as_slice()[index].0
            && live.generation == key.generation
        {
            Ok(live)
        } else {
            Err(Error::StaleGeneration)
        }
    }

    fn linked(&mut self, index: Index) -> Result<&mut Live, Error> {
        match &mut self.slots.as_mut_slice()[index.slot()].0 {
            Slot::Live(live) => Ok(live),
            Slot::Free { .. } | Slot::LastPinReserved(_) | Slot::Exhausted => Err(Error::Malformed),
        }
    }

    /// Read only this original object. Stale and foreign identities fail.
    pub fn get(&self, id: BlobId) -> Result<&[u8], Error> {
        self.get_key(self.scope.key(id)?)
    }

    pub(crate) fn get_key(&self, key: BlobKey) -> Result<&[u8], Error> {
        Ok(&self.storage.as_slice()[self.live(key)?.span.range()])
    }

    /// Edit an original span only while it has one pin.
    pub fn unique_mut(&mut self, id: BlobId) -> Result<&mut [u8], Error> {
        let live = self.live(self.scope.key(id)?)?;
        if live.pins != NonZeroU32::MIN {
            return Err(Error::Conflict);
        }
        Ok(&mut self.storage.as_mut_slice()[live.span.range()])
    }

    /// Add a local pin before an earlier cache or lookup pin is released.
    pub fn retain(&mut self, id: BlobId) -> Result<(), Error> {
        self.retain_key(self.scope.key(id)?)
    }

    pub(crate) fn retain_key(&mut self, key: BlobKey) -> Result<(), Error> {
        let pins = self.live(key)?.pins.checked_add(1).ok_or(Error::Overflow)?;
        self.linked(key.index)?.pins = pins;
        Ok(())
    }

    /// Release exactly one original pin and recycle the slot after the last pin.
    pub fn release(&mut self, id: BlobId) -> Result<(), Error> {
        self.reserve_releases([Some(id)])?.publish();
        Ok(())
    }

    pub(crate) fn release_key(&mut self, key: BlobKey) -> Result<(), Error> {
        self.release(self.scope.bind(key))
    }

    pub(crate) fn reserve_releases<const N: usize>(
        &mut self,
        ids: [Option<BlobId>; N],
    ) -> Result<ReservedReleases<'_, 'a, N>, Error> {
        let mut layout = self.layout;
        let mut edits: [Option<ReleaseEdit>; N] = [const { None }; N];
        let slots = self.slots.as_slice();
        for (n, id) in ids.into_iter().flatten().enumerate() {
            let BlobKey { index, generation } = self.scope.key(id)?;
            if index.slot() >= layout.issued {
                return Err(Error::StaleGeneration);
            }
            // A preceding removal may have changed a neighbor or consumed a pin
            // of the same object. Read staged metadata before reading the pool.
            let read = |index: Index| {
                edits[..n]
                    .iter()
                    .rev()
                    .flatten()
                    .find_map(|edit| edit.slot(index))
                    .or_else(|| slots.get(index.slot()).map(|slot| slot.0))
            };
            let live = match read(index) {
                Some(Slot::Live(live)) if live.generation == generation => live,
                _ => return Err(Error::StaleGeneration),
            };
            edits[n] = Some(ReleaseEdit::prepare(&mut layout, index, live, read)?);
        }
        Ok(ReservedReleases {
            pool: self,
            layout,
            edits,
        })
    }

    /// Reserve any number of pin releases using a view that yields the same IDs on replay.
    pub(crate) fn reserve_release_batch<I>(
        &mut self,
        ids: I,
    ) -> Result<ReleaseBatch<'_, 'a, I>, Error>
    where
        I: Iterator<Item = BlobId> + Clone,
    {
        ReleaseBatch::new(self, ids)
    }

    fn compact(&mut self) -> Result<(), Error> {
        let mut end = 0;
        let mut cursor = self.layout.first;
        let bytes = self.storage.as_mut_slice();
        let slots = self.slots.as_mut_slice();
        while let Some(index) = cursor {
            let Slot::Live(live) = &mut slots[index.slot()].0 else {
                return Err(Error::Malformed);
            };
            if live.span.offset != end {
                bytes.copy_within(live.span.range(), end);
                live.span.offset = end;
            }
            end += live.span.len;
            cursor = live.after;
        }
        self.layout.end = end;
        Ok(())
    }

    fn reserve(&mut self, len: usize) -> Result<ReservedBlob<'_>, Error> {
        let total = self
            .layout
            .live_bytes
            .checked_add(len)
            .ok_or(Error::Overflow)?;
        if total > self.capacity() {
            return Err(Error::Capacity);
        }
        let (index, generation, free) = if let Some(index) = self.layout.free {
            let Slot::Free { generation, next } = self.slots.as_slice()[index.slot()].0 else {
                return Err(Error::Malformed);
            };
            (index, generation, next)
        } else {
            let index = Index::from_slot(self.layout.issued)?;
            self.slots
                .prepare(self.layout.issued + 1, BlobSlot::EMPTY)?;
            (index, 0, None)
        };
        // Reclaim holes before requesting more heap if the live bytes fit.
        let allocated = self.storage.allocated_capacity();
        match self.layout.end.checked_add(len) {
            Some(end) if end <= self.capacity() && (end <= allocated || total > allocated) => {
                self.storage.prepare(end, 0)?;
            }
            _ => {
                self.storage.prepare(total, 0)?;
                self.compact()?;
            }
        }
        let span = Span {
            offset: self.layout.end,
            len,
        };
        let before = self.layout.last;
        let slots = self.slots.as_mut_slice();
        let (slot, previous_after) = if let Some(before) = before {
            let [slot, previous] = slots
                .get_disjoint_mut([index.slot(), before.slot()])
                .map_err(|_| Error::Malformed)?;
            let Slot::Live(previous) = &mut previous.0 else {
                return Err(Error::Malformed);
            };
            (slot, Some(&mut previous.after))
        } else {
            (&mut slots[index.slot()], None)
        };
        Ok(ReservedBlob {
            id: self.scope.bind(BlobKey { index, generation }),
            next_free: free,
            slot,
            previous_after,
            layout: &mut self.layout,
            bytes: &mut self.storage.as_mut_slice()[span.range()],
        })
    }

    pub(crate) fn reserve_copy(&mut self, bytes: &[u8]) -> Result<ReservedBlob<'_>, Error> {
        let reserved = self.reserve(bytes.len())?;
        reserved.bytes.copy_from_slice(bytes);
        Ok(reserved)
    }

    /// Encode into an unpublished span with a known wire size.
    pub(crate) fn reserve_write(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<ReservedBlob<'_>, Error> {
        let reserved = self.reserve(len)?;
        if encode(reserved.bytes)? != len {
            return Err(Error::Malformed);
        }
        Ok(reserved)
    }

    /// Allocate a zeroed span. Capacity errors leave all existing pins intact.
    pub fn allocate(&mut self, len: usize) -> Result<BlobId, Error> {
        let reserved = self.reserve(len)?;
        reserved.bytes.fill(0);
        Ok(reserved.publish())
    }

    /// Copy a caller slice into a new independent pool object.
    pub fn copy(&mut self, bytes: &[u8]) -> Result<BlobId, Error> {
        Ok(self.reserve_copy(bytes)?.publish())
    }

    pub(crate) fn copy_key(&mut self, bytes: &[u8]) -> Result<BlobKey, Error> {
        Ok(self.reserve_copy(bytes)?.publish_key())
    }

    /// Reclaim every live span without reusing any previous generation.
    pub fn clear(&mut self) -> Result<(), Error> {
        let mut cursor = self.layout.first;
        while let Some(index) = cursor {
            let live = *self.linked(index)?;
            self.slots.as_mut_slice()[index.slot()] = self.layout.reclaim(index, live.generation);
            cursor = live.after;
        }
        self.layout.first = None;
        self.layout.last = None;
        self.layout.end = 0;
        self.layout.live_bytes = 0;
        self.layout.live_objects = 0;
        Ok(())
    }

    pub(crate) fn reset_epoch(&mut self, epoch: u64) {
        self.scope.epoch = epoch;
        self.storage.reset(0);
        self.layout = Layout::default();
    }

    /// Drop the logical contents once the service has revoked all mutation authority.
    /// The pool must receive a new epoch before it can admit objects again.
    pub(crate) fn discard_until_reset(&mut self) {
        self.layout = Layout::default();
    }
}
