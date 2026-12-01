//! Selected page identities and the bounded cache of verified readbacks.

use super::{
    Error, Fault,
    recovery::{OBJECT_LIMITS, PAGE_NAMESPACE},
};
use crate::core::{
    self, Hash,
    archive::{
        CachedGraphPage, CommittedGraphPage, CommittedRoomHistory, DetachedDeletion, GraphIndex,
        GraphPageIdentity, PreparedGraphPageRef, maximum_graph_page_rows,
    },
};
use gnunet_snapshot_host::{backend::ObjectId, worker::Worker};
use std::{
    num::NonZeroU64,
    task::{Context, Poll},
};

pub(super) struct SelectedPage {
    pub(super) identity: GraphPageIdentity,
    pub(super) object: ObjectId,
    pub(super) reserved: usize,
    pub(super) rows: Counts,
}

#[derive(Clone, Copy)]
pub(super) struct Counts {
    pub(super) messages: usize,
    pub(super) sessions: usize,
}

impl Counts {
    pub(super) const fn is_empty(self) -> bool {
        self.messages == 0 && self.sessions == 0
    }

    pub(super) const fn fits(self, space: Self) -> bool {
        self.messages <= space.messages && self.sessions <= space.sessions
    }
}

#[derive(Clone, Copy)]
pub(super) struct Extension {
    pub(super) previous: GraphPageIdentity,
    pub(super) capacity: usize,
    pub(super) rows: Counts,
}

pub(super) struct PageEdit {
    identity: GraphPageIdentity,
    placement: Placement,
    reserved: usize,
    rows: Counts,
}

enum Placement {
    NewRoom { at: usize, room: SelectedRoom },
    Append { room: usize },
    Replace { room: usize, prior: usize },
}

struct SelectedRoom {
    key: Hash,
    pages: Vec<SelectedPage>,
}

impl SelectedRoom {
    fn new(key: Hash) -> Self {
        Self {
            key,
            pages: Vec::new(),
        }
    }

    fn at(&self, page: GraphPageIdentity) -> Option<usize> {
        let at = self
            .pages
            .binary_search_by_key(&page.emission(), |selected| selected.object.emission())
            .ok()?;
        (self.pages[at].identity == page).then_some(at)
    }
}

#[derive(Default)]
pub(super) struct Pages {
    index: Option<GraphIndex>,
    selected: Vec<SelectedRoom>,
    count: usize,
    reading: Option<GraphPageIdentity>,
    cached: Option<CachedGraphPage>,
    reserved: u64,
}

impl Pages {
    pub(super) fn recovered(index: GraphIndex, selected: Vec<SelectedPage>) -> Result<Self, Error> {
        let reserved = selected.iter().try_fold(0u64, |sum, page| {
            if page.reserved > OBJECT_LIMITS.bytes as usize {
                return Err(Fault::Capacity);
            }
            sum.checked_add(page.reserved as u64).ok_or(Fault::Overflow)
        })?;
        if reserved > OBJECT_LIMITS.total_bytes {
            return Err(Fault::Capacity.into());
        }
        let mut pages = Self {
            index: Some(index),
            count: selected.len(),
            reserved,
            ..Self::default()
        };
        for page in selected {
            let key = page.identity.room();
            let at = match pages.room_position(key) {
                Ok(at) => at,
                Err(at) => {
                    pages.selected.try_reserve(1).map_err(|_| Fault::Capacity)?;
                    pages.selected.insert(at, SelectedRoom::new(*key));
                    at
                }
            };
            // Recovery supplies pages in increasing storage emission order.
            let room = &mut pages.selected[at];
            room.pages.try_reserve(1).map_err(|_| Fault::Capacity)?;
            room.pages.push(page);
        }
        Ok(pages)
    }

    pub(super) fn checkpoint(&mut self, generation: NonZeroU64, peer: Option<[u8; 32]>) {
        if self.index.is_none() {
            self.index = Some(GraphIndex::empty(PAGE_NAMESPACE, generation, peer));
        }
    }

    pub(super) fn room(&self, key: &Hash) -> Option<CommittedRoomHistory<'_, '_>> {
        self.index.as_ref()?.room_history(key)
    }

    pub(super) fn object(&self, page: GraphPageIdentity) -> Option<&ObjectId> {
        self.page(page).map(|page| &page.object)
    }

    fn page(&self, page: GraphPageIdentity) -> Option<&SelectedPage> {
        let room = &self.selected[self.room_position(page.room()).ok()?];
        room.pages.get(room.at(page)?)
    }

    fn room_position(&self, key: &Hash) -> Result<usize, usize> {
        self.selected.binary_search_by(|room| room.key.cmp(key))
    }

    pub(super) fn expires(&self) -> Option<u64> {
        self.index.as_ref()?.next_deletion()
    }

    pub(super) fn expire(&self, now: u64) -> Result<Option<DetachedDeletion>, Error> {
        self.index
            .as_ref()
            .map(|index| index.expire_deletion(now))
            .transpose()
            .map(Option::flatten)
            .map_err(Into::into)
    }

    pub(super) fn append_capacity(&self) -> usize {
        if self.index.is_none() || self.count >= usize::from(OBJECT_LIMITS.count) {
            return 0;
        }
        self.append_bytes().min(u64::from(OBJECT_LIMITS.bytes)) as usize
    }

    fn append_bytes(&self) -> u64 {
        OBJECT_LIMITS.total_bytes - self.reserved
    }

    fn replacement_capacity(&self, page: &SelectedPage) -> usize {
        (page.reserved as u64 + self.append_bytes()).min(u64::from(OBJECT_LIMITS.bytes)) as usize
    }

    pub(super) fn extension(
        &self,
        key: &Hash,
        target_rows: usize,
        wanted: Counts,
        allow_partial: bool,
    ) -> Option<Extension> {
        let room = &self.selected[self.room_position(key).ok()?];
        room.pages.iter().rev().find_map(|page| {
            let rows = Counts {
                messages: wanted.messages.min(
                    target_rows
                        .min(maximum_graph_page_rows(OBJECT_LIMITS.bytes as usize))
                        .saturating_sub(page.rows.messages),
                ),
                sessions: wanted.sessions.min(
                    target_rows
                        .min(usize::from(u8::MAX))
                        .saturating_sub(page.rows.sessions),
                ),
            };
            let capacity = self.replacement_capacity(page);
            (!rows.is_empty() && (allow_partial || wanted.fits(rows)) && capacity > page.reserved)
                .then_some(Extension {
                    previous: page.identity,
                    capacity,
                    rows,
                })
        })
    }

    pub(super) fn reserved(&self, page: GraphPageIdentity) -> Option<usize> {
        self.page(page).map(|page| page.reserved)
    }

    pub(super) fn stage(
        &mut self,
        encoded: &PreparedGraphPageRef<'_>,
        identity: GraphPageIdentity,
        previous: Option<GraphPageIdentity>,
        limits: core::Limits,
    ) -> Result<PageEdit, Error> {
        let (placement, capacity, old) = match (self.room_position(identity.room()), previous) {
            (Ok(room), Some(previous)) => {
                let selected = &self.selected[room];
                let prior = selected.at(previous).ok_or(Fault::StaleGeneration)?;
                let page = self.cached.as_ref().ok_or(Fault::NotReady)?.borrow();
                if *page.identity() != previous {
                    return Err(Fault::StaleGeneration.into());
                }
                (
                    Placement::Replace { room, prior },
                    self.replacement_capacity(&selected.pages[prior]),
                    Some(page),
                )
            }
            (Ok(room), None) => {
                self.selected[room]
                    .pages
                    .try_reserve(1)
                    .map_err(|_| Fault::Capacity)?;
                (Placement::Append { room }, self.append_capacity(), None)
            }
            (Err(at), None) => {
                self.selected.try_reserve(1).map_err(|_| Fault::Capacity)?;
                let mut room = SelectedRoom::new(*identity.room());
                room.pages.try_reserve(1).map_err(|_| Fault::Capacity)?;
                (
                    Placement::NewRoom { at, room },
                    self.append_capacity(),
                    None,
                )
            }
            (Err(_), Some(_)) => return Err(Fault::StaleGeneration.into()),
        };
        let usage = self.index.as_mut().ok_or(Fault::NotReady)?.stage_page(
            encoded,
            identity,
            old.as_ref(),
            limits,
            capacity,
        )?;
        Ok(PageEdit {
            identity,
            placement,
            reserved: usage.reserved_bytes(),
            rows: Counts {
                messages: usage.message_count(),
                sessions: usage.session_count(),
            },
        })
    }

    pub(super) fn discard_staged_page(&mut self) {
        if let Some(index) = &mut self.index {
            index.discard_staged_page();
        }
    }

    pub(super) fn settle(
        &mut self,
        generation: NonZeroU64,
        peer: Option<[u8; 32]>,
        edit: Option<PageEdit>,
        object: Option<ObjectId>,
    ) -> Result<(), Error> {
        match (edit, object) {
            (None, None) => {
                if let Some(index) = &mut self.index {
                    index.carry_forward(generation, peer)?;
                } else {
                    self.index = Some(GraphIndex::empty(PAGE_NAMESPACE, generation, peer));
                }
            }
            (Some(edit), Some(object))
                if object.emission() == generation && edit.identity.emission() == generation =>
            {
                self.index
                    .as_mut()
                    .ok_or(Fault::Conflict)?
                    .settle_page(edit.identity, peer)?;
                self.reserved += edit.reserved as u64;
                let selected = SelectedPage {
                    identity: edit.identity,
                    object,
                    reserved: edit.reserved,
                    rows: edit.rows,
                };
                match edit.placement {
                    Placement::NewRoom { at, mut room } => {
                        room.pages.push(selected);
                        self.selected.insert(at, room);
                        self.count += 1;
                    }
                    Placement::Append { room } => {
                        self.selected[room].pages.push(selected);
                        self.count += 1;
                    }
                    Placement::Replace { room, prior } => {
                        let pages = &mut self.selected[room].pages;
                        let retired = pages.remove(prior);
                        pages.push(selected);
                        self.reserved -= retired.reserved as u64;
                        if self
                            .cached
                            .as_ref()
                            .is_some_and(|page| *page.borrow().identity() == retired.identity)
                        {
                            self.cached = None;
                        }
                    }
                }
            }
            _ => return Err(Fault::StaleGeneration.into()),
        }
        Ok(())
    }

    pub(super) fn cached(&self, identity: GraphPageIdentity) -> Option<CommittedGraphPage<'_, '_>> {
        self.object(identity)?;
        let page = self.cached.as_ref()?.borrow();
        (*page.identity() == identity).then_some(page)
    }

    pub(super) fn request(
        &mut self,
        worker: &mut Worker,
        identity: GraphPageIdentity,
    ) -> Result<bool, Error> {
        if self.reading.is_some() || !worker.available() {
            return Ok(false);
        }
        let object = self.object(identity).ok_or(Fault::StaleGeneration)?;
        match worker.submit_object_read(object) {
            Ok(()) => {
                self.reading = Some(identity);
                Ok(true)
            }
            Err(Fault::WouldBlock) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn poll_read(
        &mut self,
        worker: &mut Worker,
        cx: &mut Context<'_>,
        limits: core::Limits,
    ) -> Poll<Result<(), Error>> {
        let Some(identity) = self.reading else {
            return Poll::Pending;
        };
        let read = std::task::ready!(worker.poll_object_read(cx))?.ok_or(Fault::Conflict)?;
        self.reading = None;
        let (object, result) = read.into_parts();
        // An old completion can never populate the cache of a replaced page.
        if self.object(identity) == Some(&object) {
            self.cached = Some(CachedGraphPage::open(result?, identity, limits)?);
        }
        Poll::Ready(Ok(()))
    }
}
