//! Prepare index changes before a page and checkpoint can become selected together.

use super::*;
use crate::archive::PreparedGraphPageRef;

/// Space and row counts for a prepared page.
#[derive(Clone, Copy)]
pub struct GraphPageUsage {
    reserved: usize,
    message_count: usize,
    session_count: usize,
}

impl GraphPageUsage {
    /// Encoded extent plus the space reserved for future deletion schedules.
    #[must_use]
    pub const fn reserved_bytes(&self) -> usize {
        self.reserved
    }

    /// Total message rows in the newly selected page.
    #[must_use]
    pub const fn message_count(&self) -> usize {
        self.message_count
    }

    /// Total completed sessions in the newly selected page.
    #[must_use]
    pub const fn session_count(&self) -> usize {
        self.session_count
    }
}

pub(super) struct StagedPage {
    identity: GraphPageIdentity,
    facts: IndexedRoom,
    edit: Edit,
}

enum Edit {
    NewRoom(usize),
    Append(usize),
    Replace {
        room: usize,
        positions: Vec<Option<usize>>,
    },
}

impl GraphIndex {
    /// Start with an empty selection under the given previously committed root.
    #[must_use]
    pub const fn empty(
        namespace: [u8; 16],
        generation: NonZeroU64,
        historical_peer: Option<ShortHash>,
    ) -> Self {
        Self {
            namespace,
            generation,
            historical_peer,
            rooms: Vec::new(),
            staged: None,
        }
    }

    /// Stage one edit within this index before handing a cut to native storage.
    /// The selected graph stays readable until settlement. A replacement must
    /// carry every fact from the exact selected page.
    ///
    /// # Errors
    /// Refuses another pending edit, a stale identity, reused hash, mismatched
    /// replacement, invalid page encoding or insufficient capacity.
    pub fn stage_page(
        &mut self,
        encoded: &PreparedGraphPageRef<'_>,
        identity: GraphPageIdentity,
        previous: Option<&CommittedGraphPage<'_, '_>>,
        limits: crate::Limits,
        reserved_limit: usize,
    ) -> Result<GraphPageUsage, Error> {
        if self.staged.is_some() {
            return Err(Fault::Conflict.into());
        }
        self.check_successor(identity.emission())?;
        if identity.namespace() != &self.namespace {
            return Err(Fault::StaleGeneration.into());
        }
        let mut cells = [ArchiveHistoryCell::EMPTY; u8::MAX as usize];
        let page = CommittedGraphPage::decode(encoded.expose(), identity, limits, &mut cells)?;
        let reserved = page.reserved_bytes()?;
        if reserved > reserved_limit {
            return Err(Fault::Capacity.into());
        }
        let (index, generation) = page.room_position();
        let mut staged = IndexedRoom::new(
            identity,
            Slot { index, generation },
            page.accepted_through(),
        );
        let usage = GraphPageUsage {
            reserved,
            message_count: page.len(),
            session_count: page.session_count(),
        };
        staged.load_page(&page, |row| row.transition_proof())?;
        let edit = match self
            .rooms
            .binary_search_by(|room| room.key.cmp(identity.room()))
        {
            Ok(at) => {
                let room = &mut self.rooms[at];
                if room.at != staged.at {
                    return Err(Fault::StaleGeneration.into());
                }
                room.sessions
                    .prepare_append(previous, &mut staged.sessions)?;
                if let Some(previous) = previous {
                    let old = previous.identity();
                    if old.ordinal() != identity.ordinal()
                        || old.namespace() != identity.namespace()
                        || old.room() != identity.room()
                        || previous.room_position() != (index, generation)
                    {
                        return Err(Fault::StaleGeneration.into());
                    }
                    let positions = room.prepare_replacement(previous, &staged)?;
                    Edit::Replace {
                        room: at,
                        positions,
                    }
                } else {
                    if staged.sequence < room.sequence
                        || staged.rows.iter().any(|row| room.get(&row.hash).is_some())
                    {
                        return Err(Fault::Conflict.into());
                    }
                    room.reserve_update(
                        staged.rows.len(),
                        staged.rows.iter().filter(|row| row.bootstraps()).count(),
                        staged.timers.len(),
                    )?;
                    Edit::Append(at)
                }
            }
            Err(at) if previous.is_none() => {
                self.rooms.try_reserve(1).map_err(|_| Fault::Capacity)?;
                staged.index_recovery()?;
                Edit::NewRoom(at)
            }
            Err(_) => return Err(Fault::StaleGeneration.into()),
        };
        self.staged = Some(StagedPage {
            identity,
            facts: staged,
            edit,
        });
        Ok(usage)
    }

    /// Settle this index's staged edit after observing the exact selected page.
    /// This step does not allocate. The storage owner must match the original
    /// write and its exact selected object before supplying its identity.
    ///
    /// # Errors
    /// Refuses an unstaged, mismatched or stale page.
    pub fn settle_page(
        &mut self,
        selected: GraphPageIdentity,
        historical_peer: Option<ShortHash>,
    ) -> Result<(), Error> {
        self.check_successor(selected.emission())?;
        let StagedPage { facts, edit, .. } = self
            .staged
            .take_if(|staged| staged.identity == selected)
            .ok_or(Fault::StaleGeneration)?;
        match edit {
            Edit::NewRoom(at) => self.rooms.insert(at, facts),
            Edit::Append(at) => self.rooms[at].append_page(facts),
            Edit::Replace { room, positions } => self.rooms[room].replace_page(positions, facts),
        }
        self.generation = selected.emission();
        self.historical_peer = historical_peer;
        Ok(())
    }

    /// Discard an abandoned cut. The selected graph and its generation stay valid.
    pub fn discard_staged_page(&mut self) {
        self.staged = None;
    }

    /// Advance the root while carrying all exact page selections forward.
    ///
    /// # Errors
    /// Refuses a skipped or stale generation or an outstanding page edit.
    pub fn carry_forward(
        &mut self,
        generation: NonZeroU64,
        historical_peer: Option<ShortHash>,
    ) -> Result<(), Error> {
        if self.staged.is_some() {
            return Err(Fault::Conflict.into());
        }
        self.check_successor(generation)?;
        self.generation = generation;
        self.historical_peer = historical_peer;
        Ok(())
    }

    fn check_successor(&self, next: NonZeroU64) -> Result<(), Error> {
        if self.generation.checked_add(1) != Some(next) {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(())
    }
}

impl IndexedRoom {
    fn prepare_replacement(
        &mut self,
        prior: &CommittedGraphPage<'_, '_>,
        staged: &Self,
    ) -> Result<Vec<Option<usize>>, Error> {
        let mut positions = Vec::new();
        positions
            .try_reserve_exact(staged.rows.len())
            .map_err(|_| Fault::Capacity)?;
        let mut existing = 0;
        let mut added_bootstrap = 0;
        for new in &staged.rows {
            let at = self.locate(&new.hash);
            if let Some(at) = at {
                let old = &self.rows[at];
                if self.page(old) != *prior.identity()
                    || prior.position(&new.hash).is_none()
                    || !old.preserved_by(new)
                {
                    return Err(Fault::StaleGeneration.into());
                }
                existing += 1;
            } else {
                added_bootstrap += usize::from(new.bootstraps());
            }
            positions.push(at);
        }
        let added = staged.rows.len() - existing;
        if existing != prior.len() || (added != 0 && staged.sequence < self.sequence) {
            return Err(Fault::StaleGeneration.into());
        }
        self.reserve_update(added, added_bootstrap, staged.timers.len())?;
        Ok(positions)
    }

    fn reserve_update(
        &mut self,
        added: usize,
        bootstrap: usize,
        timers: usize,
    ) -> Result<(), Error> {
        self.rows.try_reserve(added).map_err(|_| Fault::Capacity)?;
        self.reserve_hash_index(added)?;
        self.bootstrap_rows
            .try_reserve(bootstrap)
            .map_err(|_| Fault::Capacity)?;
        self.timers
            .try_reserve(timers)
            .map_err(|_| Fault::Capacity.into())
    }

    fn append_page(&mut self, mut staged: Self) {
        let start = self.rows.len();
        self.rows.append(&mut staged.rows);
        self.index_appended_rows(start);
        self.finish_update(staged, false);
    }

    fn replace_page(&mut self, positions: Vec<Option<usize>>, mut staged: Self) {
        let start = self.rows.len();
        let timers = self.timers.len();
        self.timers.retain(|timer| {
            staged
                .rows
                .binary_search_by_key(&timer.hash, |row| row.hash)
                .is_err()
        });
        let mut removed_bootstrap = false;
        for (position, row) in positions.into_iter().zip(staged.rows.drain(..)) {
            if let Some(position) = position {
                let prior = &mut self.rows[position];
                removed_bootstrap |= prior.bootstraps() && !row.bootstraps();
                *prior = row;
            } else {
                self.rows.push(row);
            }
        }
        if removed_bootstrap {
            self.bootstrap_rows.retain(|&at| self.rows[at].bootstraps());
        }
        self.index_appended_rows(start);
        self.finish_update(staged, self.timers.len() != timers);
    }

    fn index_appended_rows(&mut self, start: usize) {
        for at in start..self.rows.len() {
            self.index_row(at);
        }
        let before = self.bootstrap_rows.len();
        self.bootstrap_rows
            .extend((start..self.rows.len()).filter(|&at| self.rows[at].bootstraps()));
        let (prior, appended) = self.bootstrap_rows.split_at_mut(before);
        let sequence = |&at: &usize| self.rows[at].sequence;
        appended.sort_unstable_by_key(sequence);
        if let (Some(last), Some(first)) = (prior.last(), appended.first())
            && sequence(last) > sequence(first)
        {
            // A working pin can delay an old control until after later ones.
            self.bootstrap_rows.sort_unstable_by_key(sequence);
        }
    }

    fn finish_update(&mut self, mut staged: Self, timers_removed: bool) {
        if timers_removed || !staged.timers.is_empty() {
            self.timers.append(&mut staged.timers);
            self.index_timers();
        }
        self.sessions.append_prepared(staged.sessions);
        self.sequence = self.sequence.max(staged.sequence);
        self.revision = staged.revision;
    }
}
