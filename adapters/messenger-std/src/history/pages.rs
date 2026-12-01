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
    previous: Option<GraphPageIdentity>,
    reserved: usize,
    rows: Counts,
}

#[derive(Default)]
pub(super) struct Pages {
    index: Option<GraphIndex>,
    selected: Vec<SelectedPage>,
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
        Ok(Self {
            index: Some(index),
            selected,
            reserved,
            ..Self::default()
        })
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
        self.at(page).map(|at| &self.selected[at].object)
    }

    fn at(&self, page: GraphPageIdentity) -> Option<usize> {
        let at = self
            .selected
            .binary_search_by_key(&page.emission(), |selected| selected.object.emission())
            .ok()?;
        (self.selected[at].identity == page).then_some(at)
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
        if self.index.is_none() || self.selected.len() >= usize::from(OBJECT_LIMITS.count) {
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
        self.selected.iter().rev().find_map(|page| {
            if page.identity.room() != key {
                return None;
            }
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
        self.at(page).map(|at| self.selected[at].reserved)
    }

    pub(super) fn stage(
        &mut self,
        encoded: &PreparedGraphPageRef<'_>,
        identity: GraphPageIdentity,
        previous: Option<GraphPageIdentity>,
        limits: core::Limits,
    ) -> Result<PageEdit, Error> {
        let (capacity, old) = if let Some(previous) = previous {
            let at = self.at(previous).ok_or(Fault::StaleGeneration)?;
            let page = self.cached.as_ref().ok_or(Fault::NotReady)?.borrow();
            if *page.identity() != previous {
                return Err(Fault::StaleGeneration.into());
            }
            (self.replacement_capacity(&self.selected[at]), Some(page))
        } else {
            (self.append_capacity(), None)
        };
        if previous.is_none() {
            self.selected.try_reserve(1).map_err(|_| Fault::Capacity)?;
        }
        let usage = self.index.as_mut().ok_or(Fault::NotReady)?.stage_page(
            encoded,
            identity,
            old.as_ref(),
            limits,
            capacity,
        )?;
        Ok(PageEdit {
            identity,
            previous,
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
                let prior = edit
                    .previous
                    .map(|prior| self.at(prior).ok_or(Fault::StaleGeneration))
                    .transpose()?;
                self.index
                    .as_mut()
                    .ok_or(Fault::Conflict)?
                    .settle_page(edit.identity, peer)?;
                if let Some(at) = prior {
                    let retired = self.selected.remove(at);
                    self.reserved -= retired.reserved as u64;
                    if self
                        .cached
                        .as_ref()
                        .is_some_and(|page| *page.borrow().identity() == retired.identity)
                    {
                        self.cached = None;
                    }
                }
                self.reserved += edit.reserved as u64;
                self.selected.push(SelectedPage {
                    identity: edit.identity,
                    object,
                    reserved: edit.reserved,
                    rows: edit.rows,
                });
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
