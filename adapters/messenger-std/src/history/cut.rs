//! Prepare native root cuts and retain the exact settlement work.

use super::{
    Error, Fault, History,
    pages::{Counts, PageEdit},
    recovery::PAGE_NAMESPACE,
};
use crate::core::{
    self, Core, Hash, RetainedId, Room,
    archive::{DetachedDeletion, GraphPageIdentity, SessionArchiveKey, StreamedArchive},
};
use gnunet_snapshot_host::backend::{Body, DirectorySync, SnapshotCut};
use std::ops::ControlFlow;
use zeroize::Zeroizing;

const PAGE_BATCH: usize = 64;

pub(super) struct Cut {
    pub(super) storage: SnapshotCut,
    pub(super) peer: Option<[u8; 32]>,
    pub(super) edit: Option<Edit>,
}

// Break to acquire a selected page, then prepare again against current Core.
pub(super) type Preparation = ControlFlow<GraphPageIdentity, Option<Cut>>;

pub(super) struct Edit {
    pub(super) page: PageEdit,
    pub(super) release: Option<Release>,
}

pub(super) struct Release {
    key: Hash,
    selection: Selection,
}

pub(super) enum Wait {
    // A live output pin can clear without a new history revision.
    Pin { key: Hash, hash: Hash },
    Page,
    More,
}

struct Placement {
    previous: Option<GraphPageIdentity>,
    bytes: usize,
    rows: Counts,
    allow_partial: bool,
}

#[derive(Default)]
struct Selection {
    messages: Vec<Hash>,
    sessions: Vec<SessionArchiveKey>,
}

impl Selection {
    fn counts(&self) -> Counts {
        Counts {
            messages: self.messages.len(),
            sessions: self.sessions.len(),
        }
    }

    fn collect_messages<'id, 'a>(
        &mut self,
        core: &Core<'id>,
        room: Room<'id>,
        hashes: impl Iterator<Item = &'a Hash>,
        pinned: &mut impl FnMut(Room<'id>, &Hash, Option<RetainedId<'id>>) -> bool,
        first_pin: &mut Option<Hash>,
    ) -> Result<usize, Error> {
        let mut eligible = 0;
        for hash in hashes {
            eligible += 1;
            if pinned(room, hash, core.retained_id(room, hash)?) {
                first_pin.get_or_insert(*hash);
                continue;
            }
            self.messages.try_reserve(1).map_err(|_| Fault::Capacity)?;
            self.messages.push(*hash);
            if self.messages.len() == PAGE_BATCH {
                break;
            }
        }
        Ok(eligible)
    }
}

fn near_limit(used: usize, limit: usize) -> bool {
    used >= limit - limit / 4
}

impl Release {
    pub(super) fn settle(self, core: &mut Core<'_>) -> Result<(), Error> {
        let room = core
            .retained_rooms()
            .find(|room| core.room_key(*room).is_ok_and(|key| key == &self.key))
            .ok_or(Fault::StaleGeneration)?;
        core.begin_history_detachment(room, &self.selection.messages, &self.selection.sessions)?
            .settle_resident()?;
        Ok(())
    }
}

impl History {
    pub(super) fn detachment_unblocked<'id>(
        &self,
        core: &Core<'id>,
        mut pinned: impl FnMut(Room<'id>, &Hash, Option<RetainedId<'id>>) -> bool,
    ) -> Result<bool, Error> {
        let (key, hash) = match &self.detachment_wait {
            Some(Wait::Pin { key, hash }) => (key, hash),
            Some(Wait::Page | Wait::More) => return Ok(true),
            None => return Ok(false),
        };
        let room = core
            .retained_rooms()
            .find(|room| core.room_key(*room).is_ok_and(|room_key| room_key == key))
            .ok_or(Fault::StaleGeneration)?;
        Ok(!pinned(room, hash, core.retained_id(room, hash)?))
    }

    pub(super) fn prepare_cut<'id>(
        &mut self,
        core: &mut Core<'id>,
        pinned: impl FnMut(Room<'id>, &Hash, Option<RetainedId<'id>>) -> bool,
    ) -> Result<Preparation, Error> {
        if let Some(deletion) = self.deletion.take() {
            let cut = self.prepare_deletion(core, &deletion);
            self.deletion = Some(deletion);
            return cut.map(|cut| ControlFlow::Continue(Some(cut)));
        }
        match self.prepare_detachment(core, pinned)? {
            ControlFlow::Continue(None) => (),
            ready => return Ok(ready),
        }
        let image = core.prepare_streamed_archive(self.limits.image_bytes)?;
        let (body, peer) = checkpoint(image);
        Ok(ControlFlow::Continue(Some(Cut {
            storage: SnapshotCut::checkpoint(body),
            peer,
            edit: None,
        })))
    }

    pub(super) fn prepare_detachment<'id>(
        &mut self,
        core: &mut Core<'id>,
        mut pinned: impl FnMut(Room<'id>, &Hash, Option<RetainedId<'id>>) -> bool,
    ) -> Result<Preparation, Error> {
        self.detachment_wait = None;
        if self.directory_sync != DirectorySync::Synchronized || self.historical_peer.is_none() {
            return Ok(ControlFlow::Continue(None));
        }
        let append = self.pages.append_capacity();
        let low_space = core.charged_bytes()
            >= self.limits.image_bytes - self.limits.image_bytes / 4
            || core.remaining_bytes() < self.core_limits.frame_bytes.saturating_mul(PAGE_BATCH);
        let contact_pressure = near_limit(core.working_contacts(), self.core_limits.contacts);
        let mut selection = Selection::default();
        let mut start = 0;
        while let Some((position, room)) = self.detachment_candidate(
            core,
            start,
            low_space,
            contact_pressure,
            &mut selection,
            &mut pinned,
        )? {
            start = position + 1;
            let key = *core.room_key(room)?;
            let wanted = selection.counts();
            let extension = if append == 0 {
                self.pages.extension(&key, usize::MAX, wanted, true)
            } else if wanted.messages < PAGE_BATCH && wanted.sessions < PAGE_BATCH {
                self.pages.extension(&key, PAGE_BATCH, wanted, false)
            } else {
                None
            };
            selection.messages.sort_unstable();
            selection.sessions.sort_unstable();
            if let Some(extension) = extension {
                if self.pages.cached(extension.previous).is_none() {
                    self.detachment_wait = Some(Wait::Page);
                    return Ok(ControlFlow::Break(extension.previous));
                }
                let placement = Placement {
                    previous: Some(extension.previous),
                    bytes: extension.capacity,
                    rows: extension.rows,
                    allow_partial: append == 0,
                };
                if let Some(cut) = self.detach_at(core, room, &mut selection, placement)? {
                    return Ok(ControlFlow::Continue(Some(cut)));
                }
            }
            if append != 0 {
                let placement = Placement {
                    previous: None,
                    bytes: append,
                    rows: wanted,
                    allow_partial: true,
                };
                if let Some(cut) = self.detach_at(core, room, &mut selection, placement)? {
                    return Ok(ControlFlow::Continue(Some(cut)));
                }
            }
        }
        Ok(ControlFlow::Continue(None))
    }

    fn detachment_candidate<'id>(
        &mut self,
        core: &Core<'id>,
        start: usize,
        low_space: bool,
        contact_pressure: bool,
        selection: &mut Selection,
        pinned: &mut impl FnMut(Room<'id>, &Hash, Option<RetainedId<'id>>) -> bool,
    ) -> Result<Option<(usize, Room<'id>)>, Error> {
        for (position, room) in core.retained_rooms().enumerate().skip(start) {
            let working = core.working_messages(room)?;
            let messages = low_space || near_limit(working, self.core_limits.messages_per_room);
            let epochs = near_limit(core.working_epochs(room)?, self.core_limits.epochs_per_room);
            let sessions = contact_pressure
                || near_limit(
                    core.working_sessions(room)?,
                    self.core_limits.sessions_per_room,
                );
            let pressured = messages || epochs || sessions;
            if !pressured && working < PAGE_BATCH {
                continue;
            }
            selection.messages.clear();
            selection.sessions.clear();
            let mut first_pin = None;
            let eligible = if epochs {
                selection.collect_messages(
                    core,
                    room,
                    core.detachable_epochs(room)?,
                    pinned,
                    &mut first_pin,
                )?
            } else {
                0
            };
            let eligible = if selection.messages.is_empty() && (messages || working >= PAGE_BATCH) {
                selection.collect_messages(
                    core,
                    room,
                    core.detachable_messages(room)?,
                    pinned,
                    &mut first_pin,
                )?
            } else {
                eligible
            };
            if !pressured && eligible < PAGE_BATCH {
                continue;
            }
            if sessions || !selection.messages.is_empty() {
                let flags = &mut self.session_blockers;
                let slots = core.session_detachment_flags(room)?;
                if flags.len() < slots {
                    flags
                        .try_reserve_exact(slots - flags.len())
                        .map_err(|_| Fault::Capacity)?;
                    flags.resize(slots, false);
                }
                for key in core.detachable_sessions(room, flags)?.take(PAGE_BATCH) {
                    selection
                        .sessions
                        .try_reserve(1)
                        .map_err(|_| Fault::Capacity)?;
                    selection.sessions.push(key);
                }
            }
            if !selection.counts().is_empty() {
                return Ok(Some((position, room)));
            }
            if self.detachment_wait.is_none()
                && let Some(hash) = first_pin
            {
                self.detachment_wait = Some(Wait::Pin {
                    key: *core.room_key(room)?,
                    hash,
                });
            }
        }
        Ok(None)
    }

    fn detach_at<'id>(
        &mut self,
        core: &mut Core<'id>,
        room: Room<'id>,
        selection: &mut Selection,
        placement: Placement,
    ) -> Result<Option<Cut>, Error> {
        let key = *core.room_key(room)?;
        let identity = self.emission(key)?;
        let mut count = Counts {
            messages: selection.messages.len().min(placement.rows.messages),
            sessions: selection.sessions.len().min(placement.rows.sessions),
        };
        while !count.is_empty() {
            let previous = placement.previous;
            let old = previous
                .map(|page| self.pages.cached(page).ok_or(Fault::NotReady))
                .transpose()?;
            let mut plan = core.begin_history_detachment(
                room,
                &selection.messages[..count.messages],
                &selection.sessions[..count.sessions],
            )?;
            let size = match plan.resident_page_bytes(identity, old.as_ref(), placement.bytes) {
                Ok(size) => size,
                Err(core::Error::Protocol(Fault::Capacity)) if placement.allow_partial => {
                    if count.messages != 0 {
                        count.messages /= 2;
                    } else {
                        count.sessions /= 2;
                    }
                    continue;
                }
                Err(core::Error::Protocol(Fault::Capacity)) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let mut object = buffer(size)?;
            let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
            let encoded = if let Some(old) = old {
                plan.extend_page_into(&old, identity, &mut object, no_cold)?
            } else {
                plan.prepare_page_into(identity, &mut object, no_cold)?
            };
            let (body, peer) =
                checkpoint(plan.prepare_streamed_checkpoint(self.limits.image_bytes)?);
            let prior = previous
                .map(|page| {
                    self.pages
                        .object(page)
                        .cloned()
                        .ok_or(Fault::StaleGeneration)
                })
                .transpose()?;
            let update = self
                .pages
                .stage(&encoded, identity, previous, self.core_limits)?;
            let used = encoded.into_len_for_storage();
            object.truncate(used);
            let storage = if let Some(prior) = prior {
                SnapshotCut::replace_object(body, prior, object)
            } else {
                SnapshotCut::append_object(body, object)
            };
            let mut selection = std::mem::take(selection);
            selection.messages.truncate(count.messages);
            selection.sessions.truncate(count.sessions);
            if matches!(self.detachment_wait, Some(Wait::Page)) {
                self.detachment_wait = None;
            }
            return Ok(Some(Cut {
                storage,
                peer,
                edit: Some(Edit {
                    page: update,
                    release: Some(Release { key, selection }),
                }),
            }));
        }
        Ok(None)
    }

    fn prepare_deletion(
        &mut self,
        core: &mut Core<'_>,
        deletion: &DetachedDeletion,
    ) -> Result<Cut, Error> {
        let previous = deletion.page();
        let identity = self.emission(*previous.room())?;
        let mut object = buffer(
            self.pages
                .reserved(previous)
                .ok_or(Fault::StaleGeneration)?,
        )?;
        let old = self.pages.cached(previous).ok_or(Fault::NotReady)?;
        let encoded = deletion.prepare_into(&old, identity, &mut object)?;
        let old = self
            .pages
            .object(previous)
            .ok_or(Fault::StaleGeneration)?
            .clone();
        let (body, peer) = checkpoint(core.prepare_streamed_archive(self.limits.image_bytes)?);
        let update = self
            .pages
            .stage(&encoded, identity, Some(previous), self.core_limits)?;
        let used = encoded.into_len_for_storage();
        object.truncate(used);
        Ok(Cut {
            storage: SnapshotCut::replace_object(body, old, object),
            peer,
            edit: Some(Edit {
                page: update,
                release: None,
            }),
        })
    }

    fn emission(&self, key: Hash) -> Result<GraphPageIdentity, Error> {
        Ok(GraphPageIdentity::new(
            PAGE_NAMESPACE,
            key,
            self.next_generation()?,
            0,
        ))
    }
}

fn buffer(size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(size)
        .map_err(|_| Fault::Capacity)?;
    output.resize(size, 0);
    Ok(output)
}

fn checkpoint(image: StreamedArchive) -> (Body, Option<[u8; 32]>) {
    let peer = image.historical_peer();
    let size = image.len();
    let body = match image.into_contiguous() {
        Ok(bytes) => bytes.into(),
        Err(image) => Body::encoded(size, move |out| {
            image.write_chunks(|chunk| out.write_all(chunk))
        }),
    };
    (body, peer)
}
