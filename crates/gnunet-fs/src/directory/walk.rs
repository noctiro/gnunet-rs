//! Bounded recursive work ownership over source-authenticated directory entries.
//! No I/O, namespace authentication, MIME inference or filesystem output occurs here.
use super::{ParsedEntry, RangeRef, VerifiedDirectory, VerifiedEntry};
use crate::{Content, Uri, content::VerifiedFile};
use core::ptr;
use gnunet_crypto::EddsaPublicKey;

mod storage;
#[cfg(feature = "walk-storage")]
use storage::Growing;
use storage::{Fixed, Storage};

/// Nonzero-sized identity storage borrowed for the entire walk and its handles.
#[derive(Debug, Default)]
pub struct Instance {
    _marker: u8,
}
impl Instance {
    /// Make a fresh walk identity without allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self { _marker: 0 }
    }
}
/// Original task identity; retained slots are never recycled within a walk.
#[derive(Clone, Copy, Debug)]
pub struct TaskId<'a> {
    instance: &'a Instance,
    index: usize,
}
impl PartialEq for TaskId<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.instance, other.instance) && self.index == other.index
    }
}
impl Eq for TaskId<'_> {}
/// One admitted attempt. Retrying never reuses its generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptId<'a> {
    task: TaskId<'a>,
    generation: u64,
}
impl<'a> AttemptId<'a> {
    /// Original task whose host operation this attempt owns.
    #[must_use]
    pub const fn task(self) -> TaskId<'a> {
        self.task
    }
}
/// Explicit caller classification; a MIME claim does not select this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Read and authenticate the file; do not interpret it as a directory.
    File,
    /// Read, strictly parse and schedule every directory entry.
    Directory,
}
/// Treatment of the same Content and Kind through distinct entry paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPolicy {
    /// Reuse one retained task; completion still waits for that actual task.
    Reuse,
    /// Schedule each entry path separately, charging its bytes again.
    VisitAgain,
}
/// Treatment of a directory referring to an ancestor directory Content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CyclePolicy {
    /// Refuse this entry without consuming it or changing the parent cursor.
    Reject,
    /// Record the cycle explicitly and avoid unbounded recursive descent.
    Skip,
}
/// Resource bounds; slots additionally retain the root and every accepted entry.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Root is depth0; this bounds both file and directory child depths.
    pub max_depth: usize,
    /// Unique parent-entry records admitted, excluding the root.
    pub max_entries: usize,
    /// Root plus each scheduled resolved task size; reused/cycle edges cost zero.
    pub max_total_bytes: u128,
    /// Queued, resolving, reading and cancelling tasks combined.
    pub max_queued: usize,
    /// Same content through distinct paths.
    pub shared: SharedPolicy,
    /// Ancestor directory cycles.
    pub cycles: CyclePolicy,
}
impl Limits {
    /// Maximum number of retained tasks, including the root.
    ///
    /// Returns `Error::Overflow` if the entry limit leaves no room for the root.
    pub const fn max_tasks(self) -> Result<usize, Error> {
        match self.max_entries.checked_add(1) {
            Some(tasks) => Ok(tasks),
            None => Err(Error::Overflow),
        }
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_entries: 4096,
            max_total_bytes: 1024 * 1024 * 1024,
            max_queued: 256,
            shared: SharedPolicy::Reuse,
            cycles: CyclePolicy::Reject,
        }
    }
}
/// Typed refusal. A refused entry/resolution does not consume its original task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Caller task-history or namespace-identifier storage is insufficient.
    Capacity,
    /// Recursion depth exceeded.
    Depth,
    /// Total unique parent entries exceeded.
    Entries,
    /// Scheduled content bytes exceeded.
    Bytes,
    /// Too many nonterminal tasks.
    Queue,
    /// An original task/attempt belongs elsewhere or is no longer active.
    Stale,
    /// Entry or completion belongs to another parent/target Content.
    Source,
    /// A prior parent range was overlapped or observations were out of order.
    Order,
    /// Classification differs from the original admitted intent.
    Kind,
    /// An ancestor directory cycle was refused by policy.
    Cycle,
    /// A directory receipt does not cover every entry observed by this attempt.
    Incomplete,
    /// This task still requires explicit namespace resolution.
    Unresolved,
    /// Cancellation blocks fresh effects; admitted attempts still need draining.
    Cancelled,
    /// Checked counter representation failed.
    Overflow,
    /// The original entry URI could not be parsed.
    Uri(super::Error),
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "directory walk {self:?}")
    }
}
impl core::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
enum Target {
    Content(Content),
    Namespace {
        key: EddsaPublicKey,
        start: usize,
        end: usize,
    },
}
/// Observable task disposition. Quiescent and completed are separate facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Ready for an original host read or namespace resolution attempt.
    Queued,
    /// Host owns an admitted attempt.
    Active,
    /// Cancellation requested; original host attempt is still owned.
    Cancelling,
    /// Known file/directory receipt accepted.
    Done,
    /// This edge shares another original task's result.
    Shared,
    /// Explicit ancestor-cycle policy decision.
    CycleSkipped,
    /// Intent cancelled after no admitted host operation remains.
    Cancelled,
}
#[derive(Clone, Copy, Debug)]
struct Origin {
    parent: usize,
    range: RangeRef,
}
/// Caller-owned task/history slot. Its fields cannot manufacture a live task.
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    origin: Option<Origin>,
    target: Target,
    kind: Kind,
    depth: usize,
    state: State,
    shared: usize,
    generation: u64,
    observed: usize,
    observed_end: u64,
}
impl Slot {
    /// Initialize caller storage. Only the prefix used by a Walk is meaningful;
    /// unused slots and unused identifier bytes are not cleared by the owner.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            origin: None,
            target: Target::Content(Content {
                key: [0; 64],
                query: [0; 64],
                size: 0,
            }),
            kind: Kind::File,
            depth: 0,
            state: State::Cancelled,
            shared: 0,
            generation: 0,
            observed: 0,
            observed_end: 0,
        }
    }
}
impl Default for Slot {
    fn default() -> Self {
        Self::empty()
    }
}
/// Exact work requested from the host. Namespace identifiers remain in the arena.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Read this CHK's actual blocks with FileReader.
    Content(Content),
    /// Resolve this key and namespace_identifier(attempt), then return a Content.
    Namespace(EddsaPublicKey),
}
/// One original host attempt, without a spawned worker or hidden retry.
#[derive(Clone, Copy, Debug)]
pub struct Work<'a> {
    /// Correlate every result/retry/cancel acknowledgement to this exact attempt.
    pub id: AttemptId<'a>,
    /// Explicit interpretation of eventual authenticated content.
    pub kind: Kind,
    /// Root-relative depth.
    pub depth: usize,
    /// Actual content read or unresolved namespace request.
    pub request: Request,
}
/// A resolved file attempt with a completed parent directory, ready for retrieval.
#[derive(Clone, Copy, Debug)]
pub struct FileWork<'a> {
    /// The exact attempt to settle with this file's authenticated receipt.
    pub id: AttemptId<'a>,
    /// The original resolved content, including its expected size.
    pub content: Content,
}
/// Entry/resolution disposition, including decisions that start no new I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission<'a> {
    /// New or resolved Content is ready for a fresh read attempt.
    Queued(TaskId<'a>),
    /// A namespace remains queued for a distinct resolution attempt.
    Namespace(TaskId<'a>),
    /// Retained edge depends on the other task's real outcome.
    Shared {
        /// Retained entry edge requesting this shared result.
        task: TaskId<'a>,
        /// Original task whose actual completion satisfies the edge.
        with: TaskId<'a>,
    },
    /// Explicitly recorded cycle; no recursive host task was admitted.
    CycleSkipped(TaskId<'a>),
    /// Original parent entry was already admitted, including after parent retry.
    Replay(TaskId<'a>),
}
/// Terminal disposition of one actual original host attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// A verified receipt was recorded.
    Done,
    /// Original attempt ended; same task awaits a new generation.
    Retrying,
    /// Original attempt ended under cancellation, without a success claim.
    Cancelled,
}
/// Policy-complete accounting, without availability, path or durable-output credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    /// Root plus every retained entry edge, including shared/cycle decisions.
    pub tasks: usize,
    /// Number of distinct admitted parent-entry records.
    pub entries: usize,
    /// Sum of actually scheduled Content sizes.
    pub content_bytes: u128,
    /// Actual file/directory jobs with accepted verified receipts.
    pub done: usize,
    /// Shared edges, whose original job must also finish.
    pub shared: usize,
    /// Explicit ancestor cycles avoided by policy.
    pub skipped_cycles: usize,
    /// Cancelled intents, never counted as successful jobs.
    pub cancelled: usize,
}

/// Bounded recursive scheduler over caller-provided storage.
pub type Walk<'a> = WalkStorage<'a, Fixed<'a>>;

/// Bounded recursive scheduler with storage that grows on demand.
#[cfg(feature = "walk-storage")]
pub type GrowingWalk<'a> = WalkStorage<'a, Growing>;

/// Caller-driven recursive scheduler. Retained slots and names preserve the
/// identity of each entry across retries and shared paths.
pub struct WalkStorage<'a, B> {
    instance: &'a Instance,
    storage: B,
    queued: usize,
    ready: usize,
    bytes: u128,
    next_start: usize,
    limits: Limits,
    cancelled: bool,
}
impl<'a> WalkStorage<'a, Fixed<'a>> {
    /// Admit the root after all limits are checked; refusal changes no slots.
    pub fn new(
        instance: &'a mut Instance,
        slots: &'a mut [Slot],
        names: &'a mut [u8],
        root: Content,
        kind: Kind,
        limits: Limits,
    ) -> Result<Self, Error> {
        if slots.is_empty() {
            return Err(Error::Capacity);
        }
        Self::with_storage(instance, Fixed::new(slots, names), root, kind, limits)
    }

    /// Grow retained task/name storage without invalidating task or attempt ids.
    /// Both capacities are preflighted; refusal changes neither caller buffer.
    pub fn replace_storage(
        &mut self,
        slots: &'a mut [Slot],
        names: &'a mut [u8],
    ) -> Result<(&'a mut [Slot], &'a mut [u8]), Error> {
        self.storage.replace(slots, names)
    }
}

#[cfg(feature = "walk-storage")]
impl<'a> WalkStorage<'a, Growing> {
    /// Admit the root, bounding retained rows by the entry limit plus the root
    /// and retained namespace identifiers by `max_namespace_bytes`. Capacity
    /// is allocated as entries are admitted.
    pub fn new(
        instance: &'a mut Instance,
        root: Content,
        kind: Kind,
        limits: Limits,
        max_namespace_bytes: usize,
    ) -> Result<Self, Error> {
        let storage = Growing::new(limits.max_tasks()?, max_namespace_bytes)?;
        Self::with_storage(instance, storage, root, kind, limits)
    }
}

impl<'a, B: Storage> WalkStorage<'a, B> {
    fn with_storage(
        instance: &'a mut Instance,
        mut storage: B,
        root: Content,
        kind: Kind,
        limits: Limits,
    ) -> Result<Self, Error> {
        if limits.max_queued == 0 {
            return Err(Error::Queue);
        }
        if u128::from(root.size) > limits.max_total_bytes {
            return Err(Error::Bytes);
        }
        storage.append(
            Slot {
                target: Target::Content(root),
                kind,
                state: State::Queued,
                ..Slot::empty()
            },
            &[],
        )?;
        Ok(Self {
            instance,
            storage,
            queued: 1,
            ready: 1,
            bytes: u128::from(root.size),
            next_start: 0,
            limits,
            cancelled: false,
        })
    }
    fn id(&self, index: usize) -> TaskId<'a> {
        TaskId {
            instance: self.instance,
            index,
        }
    }
    fn index(&self, id: TaskId<'_>) -> Result<usize, Error> {
        if !ptr::eq(id.instance, self.instance) || id.index >= self.storage.slots().len() {
            return Err(Error::Stale);
        }
        Ok(id.index)
    }
    fn attempt(&self, id: AttemptId<'_>) -> Result<usize, Error> {
        let index = self.index(id.task)?;
        let slot = self.storage.slots()[index];
        if slot.generation != id.generation
            || !matches!(slot.state, State::Active | State::Cancelling)
        {
            return Err(Error::Stale);
        }
        Ok(index)
    }
    /// Original root task, available before any I/O.
    #[must_use]
    pub fn root(&self) -> TaskId<'a> {
        self.id(0)
    }
    /// Current disposition of this exact retained task.
    pub fn state(&self, id: TaskId<'_>) -> Result<State, Error> {
        Ok(self.storage.slots()[self.index(id)?].state)
    }
    /// Checked position in this walk's retained task storage. Native owners can
    /// index their parallel path metadata without searching or forging handles.
    pub fn ordinal(&self, id: TaskId<'_>) -> Result<usize, Error> {
        self.index(id)
    }
    /// Original parent task and authenticated entry coordinates; root has none.
    pub fn origin(&self, id: TaskId<'_>) -> Result<Option<(TaskId<'a>, RangeRef)>, Error> {
        Ok(self.storage.slots()[self.index(id)?]
            .origin
            .map(|o| (self.id(o.parent), o.range)))
    }
    /// Admit at most one task using round-robin queued order. A failed original
    /// must be explicitly retried; a namespace is a request, never a fake file.
    pub fn begin(&mut self) -> Result<Option<Work<'a>>, Error> {
        self.begin_matching(|_| true)
    }
    /// Discover directory structure and resolve namespace references before
    /// starting independent content-file transfers.
    pub fn begin_directory_or_namespace(&mut self) -> Result<Option<Work<'a>>, Error> {
        self.begin_matching(|slot| {
            slot.kind == Kind::Directory || matches!(slot.target, Target::Namespace { .. })
        })
    }
    fn begin_matching(
        &mut self,
        eligible: impl Fn(&Slot) -> bool,
    ) -> Result<Option<Work<'a>>, Error> {
        let Some((index, slot)) = self.queued_index(|slot| eligible(slot).then_some(*slot))? else {
            return Ok(None);
        };
        Ok(Some(Work {
            id: self.start(index)?,
            kind: slot.kind,
            depth: slot.depth,
            request: match slot.target {
                Target::Content(content) => Request::Content(content),
                Target::Namespace { key, .. } => Request::Namespace(key),
            },
        }))
    }
    /// Admit the next resolved file whose parent has a complete directory receipt.
    /// This leaves directory and namespace work queued for the ordinary driver.
    pub fn begin_file(&mut self) -> Result<Option<FileWork<'a>>, Error> {
        let Some((index, content)) = self.queued_index(|slot| {
            if slot.kind == Kind::File
                && let Target::Content(content) = slot.target
                && slot
                    .origin
                    .is_none_or(|origin| self.storage.slots()[origin.parent].state == State::Done)
            {
                Some(content)
            } else {
                None
            }
        })?
        else {
            return Ok(None);
        };
        Ok(Some(FileWork {
            id: self.start(index)?,
            content,
        }))
    }
    fn queued_index<T>(
        &self,
        mut eligible: impl FnMut(&Slot) -> Option<T>,
    ) -> Result<Option<(usize, T)>, Error> {
        if self.cancelled {
            return Err(Error::Cancelled);
        }
        if self.ready == 0 {
            return Ok(None);
        }
        let slots = self.storage.slots();
        Ok((self.next_start..slots.len())
            .chain(0..self.next_start)
            .find_map(|index| {
                let slot = &slots[index];
                if slot.state != State::Queued {
                    return None;
                }
                eligible(slot).map(|item| (index, item))
            }))
    }
    fn start(&mut self, index: usize) -> Result<AttemptId<'a>, Error> {
        let slot = &mut self.storage.slots_mut()[index];
        let generation = slot.generation.checked_add(1).ok_or(Error::Overflow)?;
        slot.generation = generation;
        slot.state = State::Active;
        slot.observed = 0;
        slot.observed_end = 0;
        self.next_start = index + 1;
        self.ready -= 1;
        Ok(AttemptId {
            task: self.id(index),
            generation,
        })
    }
    /// Exact namespace bytes retained before the source parser reuses its carry.
    pub fn namespace_identifier(&self, id: AttemptId<'_>) -> Result<&[u8], Error> {
        let index = self.attempt(id)?;
        match self.storage.slots()[index].target {
            Target::Namespace { start, end, .. } => Ok(&self.storage.names()[start..end]),
            Target::Content(_) => Err(Error::Kind),
        }
    }
    fn decision(
        &self,
        parent: Option<usize>,
        content: Content,
        kind: Kind,
        exclude: Option<usize>,
    ) -> Result<(State, Option<usize>, u128), Error> {
        let slots = self.storage.slots();
        if kind == Kind::Directory {
            let mut next = parent;
            while let Some(index) = next {
                let slot = &slots[index];
                if slot.kind == Kind::Directory
                    && matches!(slot.target, Target::Content(c) if c == content)
                {
                    return match self.limits.cycles {
                        CyclePolicy::Reject => Err(Error::Cycle),
                        CyclePolicy::Skip => Ok((State::CycleSkipped, None, 0)),
                    };
                }
                next = slot.origin.map(|o| o.parent);
            }
        }
        if self.limits.shared == SharedPolicy::Reuse
            && let Some((index, _)) = slots.iter().enumerate().find(|(i, slot)| {
                Some(*i) != exclude
                    && slot.kind == kind
                    && matches!(slot.state, State::Queued | State::Active | State::Done)
                    && matches!(slot.target, Target::Content(c) if c == content)
            })
        {
            return Ok((State::Shared, Some(index), 0));
        }
        let bytes = self
            .bytes
            .checked_add(u128::from(content.size))
            .ok_or(Error::Overflow)?;
        if bytes > self.limits.max_total_bytes {
            return Err(Error::Bytes);
        }
        Ok((State::Queued, None, u128::from(content.size)))
    }
    fn admission(&self, index: usize) -> Admission<'a> {
        let task = self.id(index);
        let slot = &self.storage.slots()[index];
        match slot.state {
            State::Shared => Admission::Shared {
                task,
                with: self.id(slot.shared),
            },
            State::CycleSkipped => Admission::CycleSkipped(task),
            _ if matches!(slot.target, Target::Namespace { .. }) => Admission::Namespace(task),
            _ => Admission::Queued(task),
        }
    }
    /// Schedule only a real VerifiedEntry from this currently active directory.
    /// Resource refusal leaves both parent observation progress and task storage
    /// unchanged, so the same lending entry can be retried after host progress.
    pub fn admit(
        &mut self,
        parent: AttemptId<'_>,
        verified: VerifiedEntry<'_>,
        kind: Kind,
    ) -> Result<Admission<'a>, Error> {
        self.admit_with_uri(parent, verified, kind, || verified.entry().uri())
    }

    /// Admit an authenticated entry whose URI the caller already decoded.
    pub fn admit_parsed(
        &mut self,
        parent: AttemptId<'_>,
        parsed: &ParsedEntry<'_>,
        kind: Kind,
    ) -> Result<Admission<'a>, Error> {
        self.admit_with_uri(parent, parsed.verified(), kind, || Ok(*parsed.uri()))
    }

    fn admit_with_uri<'entry>(
        &mut self,
        parent: AttemptId<'_>,
        verified: VerifiedEntry<'entry>,
        kind: Kind,
        uri: impl FnOnce() -> Result<Uri<'entry>, super::Error>,
    ) -> Result<Admission<'a>, Error> {
        if self.cancelled {
            return Err(Error::Cancelled);
        }
        let parent_index = self.attempt(parent)?;
        let parent_slot = self.storage.slots()[parent_index];
        if parent_slot.kind != Kind::Directory {
            return Err(Error::Kind);
        }
        let Target::Content(source) = parent_slot.target else {
            return Err(Error::Unresolved);
        };
        if verified.source() != source {
            return Err(Error::Source);
        }
        let entry = verified.entry();
        let range = entry.range;
        // On the first attempt every retained child ends at or before the
        // observation cursor. A retry resets the cursor but keeps the children.
        let existing = if parent_slot.generation == 1 && range.start >= parent_slot.observed_end {
            None
        } else {
            (1..self.storage.slots().len()).find(|&i| {
                self.storage.slots()[i]
                    .origin
                    .is_some_and(|o| o.parent == parent_index && o.range == range)
            })
        };
        if let Some(index) = existing {
            if self.storage.slots()[index].kind != kind {
                return Err(Error::Kind);
            }
            if range.end <= parent_slot.observed_end {
                return Ok(Admission::Replay(self.id(index)));
            }
        }
        if range.start < parent_slot.observed_end || range.end <= range.start {
            return Err(Error::Order);
        }
        let observed = parent_slot.observed.checked_add(1).ok_or(Error::Overflow)?;
        if let Some(index) = existing {
            self.storage.slots_mut()[parent_index].observed = observed;
            self.storage.slots_mut()[parent_index].observed_end = range.end;
            return Ok(Admission::Replay(self.id(index)));
        }
        if self.storage.slots().len() > self.limits.max_entries {
            return Err(Error::Entries);
        }
        if self.storage.slots().len() == self.storage.slot_limit() {
            return Err(Error::Capacity);
        }
        let depth = parent_slot.depth.checked_add(1).ok_or(Error::Overflow)?;
        if depth > self.limits.max_depth {
            return Err(Error::Depth);
        }
        let (target, state, shared, charge, name) = match uri().map_err(Error::Uri)? {
            Uri::Content(content) => {
                let (state, shared, charge) =
                    self.decision(Some(parent_index), content, kind, None)?;
                (Target::Content(content), state, shared, charge, None)
            }
            Uri::Location(location) => {
                let content = location.content();
                let (state, shared, charge) =
                    self.decision(Some(parent_index), content, kind, None)?;
                (Target::Content(content), state, shared, charge, None)
            }
            Uri::Namespace(namespace) => {
                let bytes = namespace.identifier();
                let range = self.storage.name_range(bytes.len())?;
                (
                    Target::Namespace {
                        key: namespace.key(),
                        start: range.start,
                        end: range.end,
                    },
                    State::Queued,
                    None,
                    0,
                    Some(bytes),
                )
            }
            Uri::Keywords(_) => return Err(Error::Kind),
        };
        if state == State::Queued && self.queued >= self.limits.max_queued {
            return Err(Error::Queue);
        }
        let index = self.storage.slots().len();
        self.storage.append(
            Slot {
                origin: Some(Origin {
                    parent: parent_index,
                    range,
                }),
                target,
                kind,
                depth,
                state,
                shared: shared.unwrap_or(0),
                ..Slot::empty()
            },
            name.unwrap_or_default(),
        )?;
        self.bytes += charge;
        self.queued += usize::from(state == State::Queued);
        self.ready += usize::from(state == State::Queued);
        self.storage.slots_mut()[parent_index].observed = observed;
        self.storage.slots_mut()[parent_index].observed_end = range.end;
        Ok(self.admission(index))
    }
    /// Return an original namespace-resolution result. The caller's namespace
    /// owner authenticates its binding; this scheduler makes no namespace claim.
    /// Refusal keeps that same unresolved active attempt for correction/retry.
    pub fn resolve_namespace(
        &mut self,
        id: AttemptId<'_>,
        content: Content,
    ) -> Result<Admission<'a>, Error> {
        if self.cancelled {
            return Err(Error::Cancelled);
        }
        let index = self.attempt(id)?;
        let slot = self.storage.slots()[index];
        if !matches!(slot.target, Target::Namespace { .. }) {
            return Err(Error::Kind);
        }
        let (state, shared, charge) = self.decision(
            slot.origin.map(|o| o.parent),
            content,
            slot.kind,
            Some(index),
        )?;
        let slot = &mut self.storage.slots_mut()[index];
        slot.target = Target::Content(content);
        slot.state = state;
        slot.shared = shared.unwrap_or(0);
        self.bytes += charge;
        if state != State::Queued {
            self.queued -= 1;
        } else {
            self.ready += 1;
        }
        Ok(self.admission(index))
    }
    fn settle(&mut self, index: usize) -> Disposition {
        let slot = &mut self.storage.slots_mut()[index];
        let cancelled = slot.state == State::Cancelling;
        slot.state = if cancelled {
            State::Cancelled
        } else {
            State::Done
        };
        self.queued -= 1;
        if cancelled {
            Disposition::Cancelled
        } else {
            Disposition::Done
        }
    }
    /// Accept only an actual complete FileReader receipt for the original file.
    pub fn finish_file(
        &mut self,
        id: AttemptId<'_>,
        file: VerifiedFile,
    ) -> Result<Disposition, Error> {
        let index = self.attempt(id)?;
        if self.storage.slots()[index].kind != Kind::File {
            return Err(Error::Kind);
        }
        if !matches!(self.storage.slots()[index].target, Target::Content(c) if c == file.content())
        {
            return Err(Error::Source);
        }
        Ok(self.settle(index))
    }
    /// Strict directory completion must match this original Content and every
    /// entry observed in the current attempt. No omitted entry becomes success.
    pub fn finish_directory(
        &mut self,
        id: AttemptId<'_>,
        directory: VerifiedDirectory,
    ) -> Result<Disposition, Error> {
        let index = self.attempt(id)?;
        if self.storage.slots()[index].kind != Kind::Directory {
            return Err(Error::Kind);
        }
        if !matches!(self.storage.slots()[index].target, Target::Content(c) if c == directory.content())
        {
            return Err(Error::Source);
        }
        if self.storage.slots()[index].state != State::Cancelling
            && self.storage.slots()[index].observed != directory.entries()
        {
            return Err(Error::Incomplete);
        }
        Ok(self.settle(index))
    }
    /// The host reports that the original failed/deferred operation is terminal.
    /// A fresh generation is required on begin; cancellation cannot revive work.
    pub fn retry(&mut self, id: AttemptId<'_>) -> Result<Disposition, Error> {
        let index = self.attempt(id)?;
        if self.storage.slots()[index].state == State::Cancelling {
            return Ok(self.settle(index));
        }
        self.storage.slots_mut()[index].state = State::Queued;
        self.ready += 1;
        Ok(Disposition::Retrying)
    }
    /// Cancel queued intent immediately, retaining admitted originals until the
    /// host drains them and calls cancelled or returns their actual receipt.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        for slot in self.storage.slots_mut() {
            match slot.state {
                State::Queued => {
                    slot.state = State::Cancelled;
                    self.queued -= 1;
                    self.ready -= 1;
                }
                State::Active => slot.state = State::Cancelling,
                _ => {}
            }
        }
    }
    /// Acknowledge physical termination of this exact original cancelled attempt.
    pub fn cancelled(&mut self, id: AttemptId<'_>) -> Result<Disposition, Error> {
        let index = self.attempt(id)?;
        if self.storage.slots()[index].state != State::Cancelling {
            return Err(Error::Stale);
        }
        Ok(self.settle(index))
    }
    /// True only when no admitted original is active. Queued work can still exist.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        !self
            .storage
            .slots()
            .iter()
            .any(|s| matches!(s.state, State::Active | State::Cancelling))
    }
    /// Current policy accounting, independently of completion or cancellation.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let count = |state| {
            self.storage
                .slots()
                .iter()
                .filter(|s| s.state == state)
                .count()
        };
        Summary {
            tasks: self.storage.slots().len(),
            entries: self.storage.slots().len() - 1,
            content_bytes: self.bytes,
            done: count(State::Done),
            shared: count(State::Shared),
            skipped_cycles: count(State::CycleSkipped),
            cancelled: count(State::Cancelled),
        }
    }
    /// Policy traversal is complete only after every original has a verified
    /// receipt and every shared dependency finished. Cancellation is never success.
    #[must_use]
    pub fn completion(&self) -> Option<Summary> {
        if self.cancelled || self.queued != 0 {
            return None;
        }
        let ready = self.storage.slots().iter().all(|slot| match slot.state {
            State::Done | State::CycleSkipped => true,
            State::Shared => self.storage.slots()[slot.shared].state == State::Done,
            _ => false,
        });
        ready.then(|| self.summary())
    }
}
