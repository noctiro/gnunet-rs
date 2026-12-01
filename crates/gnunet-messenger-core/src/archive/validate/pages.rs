//! Recovery view joining working slots with the exact selected durable pages.

use super::super::{ArchivedEpochs, ArchivedSessions, CommittedGraphPage, MessageRecord};
#[cfg(feature = "alloc")]
use super::super::{GraphIndex, index::IndexedRoom};
use super::sessions::Anchor;
use crate::{
    Error, Hash, room_history::AcceptedFacts, room_storage::RoomDirectory, state::RoomRow,
};
use gnunet_types::Error as Fault;

/// The immutable graph pages selected with one working checkpoint by the
/// native storage owner. The caller must have pinned the original committed
/// root and checked each page's exact storage receipt against that root.
#[derive(Clone, Copy)]
pub struct CommittedGraphPages<'archive, 'index>(Selection<'archive, 'index>);

#[derive(Clone, Copy)]
enum Selection<'archive, 'index> {
    Borrowed {
        namespace: [u8; 16],
        pages: &'index [CommittedGraphPage<'archive, 'index>],
    },
    #[cfg(feature = "alloc")]
    Indexed(&'index GraphIndex),
}

impl<'archive, 'index> CommittedGraphPages<'archive, 'index> {
    /// Lend all selected pages, in stable root directory order. Recovery
    /// checks their identities and graph against the selected working image.
    pub const fn new(
        namespace: [u8; 16],
        pages: &'index [CommittedGraphPage<'archive, 'index>],
    ) -> Self {
        Self(Selection::Borrowed { namespace, pages })
    }

    pub(in crate::archive) const EMPTY: Self = Self::new([0; 16], &[]);

    #[cfg(feature = "alloc")]
    pub(in crate::archive) const fn indexed(index: &'index GraphIndex) -> Self {
        Self(Selection::Indexed(index))
    }

    const fn borrowed(self) -> &'index [CommittedGraphPage<'archive, 'index>] {
        match self.0 {
            Selection::Borrowed { pages, .. } => pages,
            #[cfg(feature = "alloc")]
            Selection::Indexed(_) => &[],
        }
    }

    #[cfg(feature = "alloc")]
    fn room(self, room: &Hash) -> Option<&'index IndexedRoom> {
        match self.0 {
            Selection::Indexed(index) => index.room(room),
            Selection::Borrowed { .. } => None,
        }
    }

    pub(in crate::archive) fn has_room(self, key: &Hash) -> bool {
        #[cfg(feature = "alloc")]
        if self.room(key).is_some() {
            return true;
        }
        self.borrowed()
            .iter()
            .any(|page| page.identity().room() == key)
    }

    pub(in crate::archive) fn sessions(self, key: &'index Hash) -> ArchivedSessions<'index> {
        #[cfg(feature = "alloc")]
        if let Some(room) = self.room(key) {
            return ArchivedSessions::Index(room);
        }
        ArchivedSessions::Pages {
            key,
            pages: self.borrowed(),
        }
    }

    pub(super) fn check_directory<const ROOMS: usize>(
        &self,
        rooms: &RoomDirectory<'_, ROOMS>,
    ) -> Result<(), Error> {
        let (namespace, pages) = match self.0 {
            Selection::Borrowed { namespace, pages } => (namespace, pages),
            // GraphRecovery checked every page against this same working graph
            // before it released the originals.
            #[cfg(feature = "alloc")]
            Selection::Indexed(_) => return Ok(()),
        };
        for (i, page) in pages.iter().enumerate() {
            let id = page.identity();
            if id.namespace() != &namespace {
                return Err(Fault::Authentication.into());
            }
            let (slot, room) = rooms
                .iter()
                .find(|(_, room)| &room.key == id.room())
                .ok_or(Fault::StaleGeneration)?;
            if page.room_position() != (slot.index, slot.generation)
                || page.accepted_through() > room.sequence
            {
                return Err(Fault::StaleGeneration.into());
            }
            for previous in &pages[..i] {
                if previous.identity() == id {
                    return Err(Fault::Conflict.into());
                }
                if previous.identity().room() == id.room() {
                    page.check_disjoint_sessions(previous)?;
                }
            }
        }
        Ok(())
    }
}

pub(super) struct RoomGraph<'room, 'id, 'archive, 'index> {
    room: &'room RoomRow<'id>,
    pages: CommittedGraphPages<'archive, 'index>,
    width: usize,
}

impl<'room, 'id, 'archive, 'index> RoomGraph<'room, 'id, 'archive, 'index> {
    pub(super) fn new(
        room: &'room RoomRow<'id>,
        pages: CommittedGraphPages<'archive, 'index>,
    ) -> Result<Self, Error> {
        let mut this = Self {
            room,
            pages,
            width: room.history.backed_slots(),
        };
        let width = this.room_pages().try_fold(this.width, |width, page| {
            width.checked_add(page.len()).ok_or(Fault::Overflow)
        })?;
        #[cfg(feature = "alloc")]
        let width = width
            .checked_add(this.indexed_room().map_or(0, |room| room.rows.len()))
            .ok_or(Fault::Overflow)?;
        this.width = width;
        Ok(this)
    }

    fn room_pages(&self) -> impl Iterator<Item = &CommittedGraphPage<'archive, 'index>> {
        self.pages
            .borrowed()
            .iter()
            .filter(move |page| page.identity().room() == &self.room.key)
    }

    #[cfg(feature = "alloc")]
    fn indexed_room(&self) -> Option<&IndexedRoom> {
        self.pages.room(&self.room.key)
    }

    pub(super) const fn width(&self) -> usize {
        self.width
    }

    pub(super) fn epochs(&self) -> ArchivedEpochs<'_> {
        #[cfg(feature = "alloc")]
        if let Some(room) = self.indexed_room() {
            return ArchivedEpochs::Index(room);
        }
        ArchivedEpochs::Pages {
            key: &self.room.key,
            pages: self.pages.borrowed(),
        }
    }

    pub(super) fn sessions(&self) -> ArchivedSessions<'_> {
        self.pages.sessions(&self.room.key)
    }

    pub(super) fn check_indexed_authors(&self) -> Result<(), Error> {
        #[cfg(feature = "alloc")]
        if let Some(indexed) = self.indexed_room() {
            let archived = self.sessions();
            for auth in indexed
                .rows
                .iter()
                .filter_map(super::super::index::IndexedRow::member_auth)
            {
                self.room.historical_signer(auth, archived)?;
            }
        }
        Ok(())
    }

    pub(super) fn detached_anchor(&self, hash: &Hash) -> Result<Option<Anchor>, Error> {
        #[cfg(feature = "alloc")]
        if let Some(row) = self.indexed_room().and_then(|room| room.get(hash)) {
            let facts = row.facts();
            return Ok(Some(Anchor::new(
                facts.kind,
                facts.phase,
                facts.semantic_applied,
                row.owner,
                row.transition(),
            )));
        }
        for page in self.room_pages() {
            if let Some(at) = page.position(hash) {
                let row = page.record(at)?;
                let proof = row.transition_proof()?;
                return Ok(Some(Anchor::new(
                    row.kind,
                    row.phase,
                    row.semantic_applied,
                    row.owner,
                    proof,
                )));
            }
        }
        Ok(None)
    }

    pub(super) fn epoch_edges(
        &self,
    ) -> impl Iterator<Item = Result<(usize, [Option<usize>; 2]), Error>> {
        let archive = self.epochs();
        let edges = move |hash: Hash, parents: [Hash; 2], complete: bool| {
            let (at, _) = self.locate(&hash)?.ok_or(Fault::Malformed)?;
            let mut links = [None; 2];
            for (parent, link) in parents.iter().zip(&mut links) {
                if *parent == [0; 64] {
                    continue;
                }
                if self.room.find_epoch(parent).is_some() || archive.find(parent)?.is_some() {
                    *link = Some(self.locate(parent)?.ok_or(Fault::Malformed)?.0);
                } else if complete {
                    return Err(Fault::Malformed.into());
                }
            }
            Ok((at, links))
        };
        self.room
            .epochs
            .iter()
            .map(move |(_, epoch)| edges(epoch.hash, epoch.parents, epoch.is_complete()))
            .chain(archive.facts().map(move |epoch| {
                let epoch = epoch?;
                edges(epoch.hash, epoch.parents, true)
            }))
    }

    pub(super) fn borrowed_rows(
        &self,
    ) -> impl Iterator<Item = Result<MessageRecord<'archive>, Error>> {
        self.room_pages()
            .flat_map(|page| (0..page.len()).map(move |index| page.record(index)))
    }

    fn detached_facts(&self) -> impl Iterator<Item = Result<AcceptedFacts, Error>> {
        let borrowed = self.borrowed_rows().map(|row| Ok(row?.graph_facts()));
        #[cfg(feature = "alloc")]
        let borrowed = borrowed.chain(
            self.indexed_room()
                .into_iter()
                .flat_map(|room| room.rows.iter().map(|row| Ok(row.facts()))),
        );
        borrowed
    }

    pub(super) fn sequences(&self) -> impl Iterator<Item = Result<u64, Error>> {
        let borrowed = self
            .room
            .history
            .iter()
            .map(|(_, node)| Ok(node.sequence))
            .chain(self.room_pages().flat_map(|page| {
                page.index_keys().map(|(_, bytes)| {
                    let sequence = bytes.try_into().map_err(|_| Fault::Malformed)?;
                    Ok(u64::from_be_bytes(sequence))
                })
            }));
        #[cfg(feature = "alloc")]
        let borrowed = borrowed.chain(
            self.indexed_room()
                .into_iter()
                .flat_map(|room| room.rows.iter().map(|row| Ok(row.sequence.get()))),
        );
        borrowed
    }

    pub(super) fn locate(&self, hash: &Hash) -> Result<Option<(usize, bool)>, Error> {
        if let Some(slot) = self.room.find_node(hash) {
            return Ok(Some((slot.index, self.room.history.get(slot)?.complete)));
        }
        let mut base = self.room.history.backed_slots();
        for page in self.room_pages() {
            if let Some(index) = page.position(hash) {
                // CommittedGraphPage only opens complete records.
                return Ok(Some((base + index, true)));
            }
            base += page.len();
        }
        #[cfg(feature = "alloc")]
        if let Some(index) = self.indexed_room().and_then(|room| room.locate(hash)) {
            return Ok(Some((base + index, true)));
        }
        Ok(None)
    }

    pub(super) fn parents(
        &self,
        hashes: &[Hash; 2],
        complete: bool,
    ) -> Result<[Option<usize>; 2], Error> {
        let mut parents = [None; 2];
        for (index, hash) in hashes.iter().enumerate() {
            if *hash == [0; 64] {
                continue;
            }
            match self.locate(hash)? {
                Some((at, ready)) if !complete || ready => parents[index] = Some(at),
                None if !complete => (),
                _ => return Err(Fault::Malformed.into()),
            }
        }
        Ok(parents)
    }

    pub(super) fn edges(&self) -> impl Iterator<Item = Result<(usize, [Option<usize>; 2]), Error>> {
        let base = self.room.history.backed_slots();
        self.room
            .history
            .iter()
            .map(|(slot, node)| Ok((slot.index, self.parents(&node.parents, node.complete)?)))
            .chain(self.detached_facts().enumerate().map(move |(at, entry)| {
                let index = base + at;
                let row = entry?;
                // Working rows and earlier pages win lookup. Any duplicate
                // would give this record somebody else's graph coordinate.
                if self.locate(&row.hash)? != Some((index, true)) {
                    return Err(Fault::Conflict.into());
                }
                Ok((index, self.parents(&row.parents, true)?))
            }))
    }
}
