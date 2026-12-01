//! Explicit Rust-owned committed history store and one bounded storage worker.
//! Startup recovery streams the original before the history worker starts.
use crate::core::{
    self, Hash,
    archive::{
        CommittedGraphPage, CommittedRoomHistory, DetachedDeletion, GraphOriginal,
        GraphPageIdentity,
    },
};
use gnunet_snapshot_host::{
    Namespace,
    backend::{self, DirectorySync},
    worker::{Completion, Job, Stopped, Worker},
};
use gnunet_types::Error as Fault;
use std::{
    fmt,
    num::NonZeroU64,
    ops::ControlFlow,
    path::Path,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;
mod cut;
mod pages;
mod recovery;
/// Exact storage, source and codec failures; bodies are never printable.
#[derive(Debug)]
pub enum Error {
    /// Invalid namespace/generation/resource state.
    Protocol(Fault),
    /// Actual historical graph/retained signature check failed.
    Core(core::Error),
    /// Actual original filesystem failure, including Unknown and cleanup errors.
    Store(Arc<backend::Failure>),
    /// Actual worker startup failure.
    Io(std::io::Error),
    /// Independent original completion and worker shutdown failures.
    Shutdown {
        /// Original admitted image completion failure.
        completion: Box<Error>,
        /// Independent worker drain/join failure.
        worker: Box<Error>,
    },
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Core(e) => e.fmt(f),
            Self::Store(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Shutdown { completion, worker } => {
                write!(
                    f,
                    "history completion: {completion}; worker shutdown: {worker}"
                )
            }
        }
    }
}
impl std::error::Error for Error {}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<core::Error> for Error {
    fn from(e: core::Error) -> Self {
        Self::Core(e)
    }
}

impl From<backend::Failure> for Error {
    fn from(e: backend::Failure) -> Self {
        Self::Store(Arc::new(e))
    }
}
/// Explicit maximum one retained image, microbatch interval and finite event cut.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Full serialized image including raw chat frames. Actual capacities stay bounded.
    pub image_bytes: usize,
    /// Maximum events gathered before forcing the next original snapshot admission.
    pub batch_events: u64,
    /// Maximum gathering interval; filesystem completion itself has no false deadline.
    pub batch_delay: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            image_bytes: 16 * 1024 * 1024,
            batch_events: 32,
            batch_delay: Duration::from_millis(16),
        }
    }
}
struct Pending {
    job: Job,
    generation: NonZeroU64,
    revision: u64,
    peer: Option<[u8; 32]>,
    edit: Option<cut::Edit>,
}
/// Original local observations. Queued is not a durable/publication receipt.
#[derive(Clone, Copy, Debug)]
pub enum Progress {
    /// Actual original image admitted to the one storage worker queue.
    Queued {
        /// Attempted next generation, not success.
        generation: u64,
        /// Working checkpoint bytes, excluding the storage envelope.
        bytes: usize,
    },
    /// Actual private committed worker receipt, including real file/directory sync.
    Committed {
        /// Actual definitely committed generation.
        generation: u64,
    },
}

pub(crate) enum RoomTurn {
    Idle,
    Progress,
    Blocked(core::Error),
}

impl RoomTurn {
    pub(crate) fn from_core(result: Result<usize, core::Error>) -> Result<Self, core::Error> {
        match result {
            Ok(0) => Ok(Self::Idle),
            Ok(_) => Ok(Self::Progress),
            Err(error @ core::Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                Ok(Self::Blocked(error))
            }
            Err(error) => Err(error),
        }
    }
}

/// Source-free Core tied to the exact original owned History store. Private
/// construction prevents accidentally pairing another store/image generation.
pub struct Restored<'id> {
    pub(crate) core: core::Core<'id>,
    pub(crate) domain: Arc<()>,
}
impl<'id> Restored<'id> {
    pub(crate) fn profile(&self) -> core::wire::profile::Profile {
        self.core.local_profile()
    }
    pub(crate) fn into_core(self) -> core::Core<'id> {
        self.core
    }
}

/// One explicit worker and one original immutable pending image. No automatic
/// retries after Unknown; drop joins the actual original worker before release.
pub struct History {
    worker: Worker,
    domain: Arc<()>,
    limits: Limits,
    generation: u64,
    revision: u64,
    committed: u64,
    pending: Option<Pending>,
    deletion: Option<DetachedDeletion>,
    due: Option<Instant>,
    historical_peer: Option<[u8; 32]>,
    pages: pages::Pages,
    core_limits: core::Limits,
    session_blockers: Vec<bool>,
    directory_sync: DirectorySync,
    detachment_wait: Option<cut::Wait>,
    failed: bool,
}
impl History {
    /// Actually open only a new/exactly marked Rust Messenger directory, restore
    /// trusted committed history, and start the explicit sole writer. Call at
    /// PROGRAM startup after UID/GID setup, never from a socket poll callback.
    /// The caller supplies a separate original instance for the recovered Core;
    /// a still-borrowed initial Server core instance cannot be reused here.
    pub fn open<'id>(
        instance: &'id mut core::Instance,
        directory: impl AsRef<Path>,
        core_limits: core::Limits,
        profile: core::wire::profile::Profile,
        limits: Limits,
    ) -> Result<(Self, Restored<'id>), Error> {
        if limits.image_bytes == 0
            || limits.batch_events == 0
            || limits.batch_delay.is_zero()
            || Instant::now().checked_add(limits.batch_delay).is_none()
        {
            return Err(Fault::InvalidInput.into());
        }
        let recovery::Opened {
            store,
            core,
            historical_peer,
            pages,
            directory_sync,
        } = recovery::open(
            instance,
            directory.as_ref(),
            core_limits,
            profile,
            limits.image_bytes,
        )?;
        let generation = store.generation();
        let worker = Worker::start(store).map_err(Error::Io)?;
        let dirty = u64::from(generation == 0);
        let due = (dirty != 0).then(Instant::now);
        let domain = Arc::new(());
        Ok((
            Self {
                domain: domain.clone(),
                worker,
                limits,
                generation,
                revision: dirty,
                committed: 0,
                pending: None,
                deletion: None,
                due,
                historical_peer,
                pages,
                core_limits,
                session_blockers: Vec::new(),
                directory_sync,
                detachment_wait: None,
                failed: false,
            },
            Restored { core, domain },
        ))
    }
    pub(crate) fn check_restored(&self, restored: &Restored<'_>) -> Result<(), Error> {
        if !Arc::ptr_eq(&self.domain, &restored.domain) {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(())
    }

    pub(crate) const fn workspace_limit(&self) -> usize {
        self.core_limits.messages_per_room.saturating_add(
            recovery::OBJECT_LIMITS.count as usize
                * core::archive::maximum_graph_page_rows(recovery::OBJECT_LIMITS.bytes as usize),
        )
    }

    pub(crate) const fn room_limit(&self) -> usize {
        self.core_limits.rooms
    }

    pub(crate) fn room(&self, key: &Hash) -> Option<CommittedRoomHistory<'_, '_>> {
        self.pages.room(key)
    }

    pub(crate) fn cached_page(
        &self,
        page: GraphPageIdentity,
    ) -> Option<CommittedGraphPage<'_, '_>> {
        self.pages.cached(page)
    }

    pub(crate) fn original_view(
        &self,
        location: GraphOriginal,
    ) -> Result<Option<CommittedRoomHistory<'_, '_>>, Error> {
        let page = location.page();
        self.room(page.room())
            .zip(self.cached_page(page))
            .map(|(history, bytes)| history.with_indexed_page(location, bytes))
            .transpose()
            .map_err(Into::into)
    }

    pub(crate) fn advance_room<'id>(
        &mut self,
        core: &mut core::Core<'id>,
        room: core::Room<'id>,
        now: u64,
    ) -> Result<RoomTurn, Error> {
        if !self.can_advance(core) {
            return Ok(RoomTurn::Idle);
        }
        let Some(view) = self.pages.room(core.room_key(room)?) else {
            return Ok(RoomTurn::from_core(core.advance(room, now))?);
        };
        if self.deletion.is_some() {
            // Finish the working graph while the first edit waits for its
            // page. A second DELETE stays queued until that root is selected.
            return Ok(RoomTurn::from_core(
                core.advance_with_committed_history(room, now, view),
            )?);
        }
        let mut deletion = None;
        let result = core.advance_with_detached_deletion(room, now, view, &mut deletion);
        if let Some(deletion) = deletion {
            if let Err(error) = result {
                self.failed = true;
                return Err(error.into());
            }
            self.queue_deletion(deletion)?;
            return Ok(RoomTurn::Progress);
        }
        Ok(RoomTurn::from_core(result)?)
    }

    fn queue_deletion(&mut self, deletion: DetachedDeletion) -> Result<(), Error> {
        self.changed()?;
        self.deletion = Some(deletion);
        self.due = Some(Instant::now());
        Ok(())
    }

    pub(crate) fn can_advance(&self, core: &core::Core<'_>) -> bool {
        // A recovered Core can only checkpoint nonempty history after the host
        // applies a real local peer. The applied peer remains available for
        // the final cut after the signing connection closes.
        !self.failed && !self.frozen() && core.has_configured_local_peer()
    }

    pub(crate) fn expire_deletion(&mut self, core: &core::Core<'_>, now: u64) -> Result<(), Error> {
        if self.deletion_deadline(core).is_some_and(|at| at <= now)
            && let Some(deletion) = self.pages.expire(now)?
        {
            self.queue_deletion(deletion)?;
        }
        Ok(())
    }

    pub(crate) fn deletion_deadline(&self, core: &core::Core<'_>) -> Option<u64> {
        if !self.can_advance(core) || self.deletion.is_some() {
            return None;
        }
        self.pages.expires()
    }

    pub(crate) const fn awaiting_deletion(&self) -> bool {
        self.deletion.is_some()
    }

    pub(crate) fn request_page(&mut self, page: GraphPageIdentity) -> Result<bool, Error> {
        if !self.failed
            && self.deletion.is_none()
            && !matches!(self.detachment_wait, Some(cut::Wait::Page))
            && !self.write_due()
        {
            return self.pages.request(&mut self.worker, page);
        }
        Ok(false)
    }

    pub(crate) fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let result = self.pages.poll_read(&mut self.worker, cx, self.core_limits);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }

    fn write_due(&self) -> bool {
        self.deletion.is_some()
            || self.revision - self.committed >= self.limits.batch_events
            || self.deadline().is_some_and(|until| Instant::now() >= until)
    }
    /// Current known actual durable generation, never an attempted-write counter.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Last public local peer in the committed archive; historical metadata only.
    #[must_use]
    pub const fn historical_peer(&self) -> Option<[u8; 32]> {
        self.historical_peer
    }
    /// Whether this cut is committed and no preparation/commit remains outstanding.
    #[must_use]
    pub fn ready(&self) -> bool {
        !self.failed
            && self.revision == self.committed
            && self.pending.is_none()
            && self.deletion.is_none()
    }
    /// An admitted immutable image freezes persisted Core mutations until its
    /// exact receipt; physical socket writes/close and owned PILS results can drain.
    #[must_use]
    pub fn frozen(&self) -> bool {
        self.pending.is_some()
    }
    /// Record a real local business transition. This grants no durable acceptance.
    pub fn changed(&mut self) -> Result<(), Error> {
        if self.failed {
            return Err(Fault::OutcomeUnknown.into());
        }
        self.revision = self.revision.checked_add(1).ok_or(Fault::Overflow)?;
        if self.due.is_none() {
            self.due = Some(
                Instant::now()
                    .checked_add(self.limits.batch_delay)
                    .ok_or(Fault::Overflow)?,
            )
        }
        Ok(())
    }
    /// A real local identity transition requires its own current checkpoint.
    /// Historical peer metadata is updated only by the original worker receipt.
    pub(crate) fn identity_changed(&mut self) -> Result<(), Error> {
        self.changed()?;
        self.due = Some(Instant::now());
        Ok(())
    }
    /// Select the original next scheduling wake; actual fsync never becomes success
    /// because this instant elapsed or because a waiting future was canceled.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        if !self.frozen() && !self.failed && self.revision != self.committed {
            self.due
        } else {
            None
        }
    }
    /// Poll actual worker completions and prepare the next bounded checkpoint.
    /// Caller prevents persisted Core mutations while frozen() is true.
    pub(crate) fn poll<'id>(
        &mut self,
        cx: &mut Context<'_>,
        core: &mut core::Core<'id>,
        force: bool,
        mut pinned: impl FnMut(core::Room<'id>, &Hash, Option<core::RetainedId<'id>>) -> bool,
    ) -> Poll<Result<Progress, Error>> {
        if self.failed {
            return Poll::Ready(Err(Fault::OutcomeUnknown.into()));
        }
        match self.worker.poll(cx) {
            Poll::Ready(Ok(Some(completion))) => {
                return Poll::Ready(self.completion(completion, Some(core)));
            }
            Poll::Ready(Ok(None)) => {
                self.failed = true;
                return Poll::Ready(Err(Fault::Closed.into()));
            }
            Poll::Ready(Err(e)) => {
                self.failed = true;
                return Poll::Ready(Err(e.into()));
            }
            Poll::Pending => {}
        }
        if self.pending.is_some() {
            return Poll::Pending;
        }
        let maintenance = self.revision == self.committed;
        if (maintenance && !self.detachment_unblocked(core, &mut pinned)?)
            || (!maintenance && !force && !self.write_due())
        {
            return Poll::Pending;
        }
        if !self.worker.available() {
            std::task::ready!(self.poll_read(cx))?;
        }
        if let Some(page) = self.deletion.as_ref().map(DetachedDeletion::page)
            && self.pages.cached(page).is_none()
        {
            self.pages.request(&mut self.worker, page)?;
            std::task::ready!(self.poll_read(cx))?;
        }
        let prepared = if maintenance {
            self.prepare_detachment(core, &mut pinned)
        } else {
            self.prepare_cut(core, &mut pinned)
        };
        let cut = match prepared {
            Ok(ControlFlow::Continue(Some(cut))) => cut,
            Ok(ControlFlow::Continue(None)) => return Poll::Pending,
            Ok(ControlFlow::Break(page)) => {
                self.pages.request(&mut self.worker, page)?;
                std::task::ready!(self.poll_read(cx))?;
                // The read can finish before its first poll. Schedule the
                // same preparation again from the verified selected page.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Err(Error::Core(core::Error::Protocol(Fault::WouldBlock))) if !force => {
                return Poll::Pending;
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        let result = self.submit_cut(cut, maintenance);
        if result.is_err() {
            self.pages.discard_staged_page();
        }
        Poll::Ready(result)
    }

    fn submit_cut(
        &mut self,
        cut::Cut {
            storage,
            peer,
            edit,
        }: cut::Cut,
        maintenance: bool,
    ) -> Result<Progress, Error> {
        let generation = self.next_generation()?;
        if maintenance {
            // Only admission of an actual maintenance cut creates a revision.
            self.changed()?;
        }
        let bytes = storage.body().len();
        let job = match self.worker.submit_cut(self.generation, storage) {
            Ok(job) => job,
            Err((error, _)) => {
                self.failed = true;
                return Err(error.into());
            }
        };
        self.deletion = None;
        self.pending = Some(Pending {
            job,
            generation,
            revision: self.revision,
            peer,
            edit,
        });
        Ok(Progress::Queued {
            generation: generation.get(),
            bytes,
        })
    }
    fn next_generation(&self) -> Result<NonZeroU64, Fault> {
        self.generation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Fault::Overflow)
    }

    fn completion(
        &mut self,
        completion: Completion,
        core: Option<&mut core::Core<'_>>,
    ) -> Result<Progress, Error> {
        let result = self.settle_cut(completion, core);
        if result.is_err() {
            self.pages.discard_staged_page();
            self.failed = true;
        }
        result
    }

    fn settle_cut(
        &mut self,
        completion: Completion,
        core: Option<&mut core::Core<'_>>,
    ) -> Result<Progress, Error> {
        let selected = completion.selected_object().cloned();
        let (job, result) = completion.into_parts();
        let pending = self.pending.take().ok_or(Fault::StaleGeneration)?;
        if job != pending.job
            || job.namespace() != Namespace::Messenger
            || pending.generation != self.next_generation()?
            || !(self.committed < pending.revision && pending.revision <= self.revision)
        {
            return Err(Fault::StaleGeneration.into());
        }
        let receipt = result.map_err(Error::Store)?;
        let generation = pending.generation.get();
        if receipt.namespace() != Namespace::Messenger
            || receipt.generation() != generation
            || pending.edit.is_some() && receipt.directory_sync() != DirectorySync::Synchronized
        {
            return Err(Fault::StaleGeneration.into());
        }
        let (page, release) = pending
            .edit
            .map_or((None, None), |edit| (Some(edit.page), edit.release));
        self.pages
            .settle(pending.generation, pending.peer, page, selected)?;
        if let Some(release) = release {
            match core {
                Some(core) => {
                    release.settle(core)?;
                    self.detachment_wait = Some(cut::Wait::More);
                }
                // A caller stopping without Core must recover the selected
                // root before it can reuse the room.
                None => self.failed = true,
            }
        }
        self.directory_sync = self.directory_sync.combine(receipt.directory_sync());
        self.generation = generation;
        self.committed = pending.revision;
        self.historical_peer = pending.peer;
        if self.committed == self.revision {
            self.due = None;
        }
        Ok(Progress::Committed { generation })
    }
    /// Flush the exact final accepted image after real MQ stop, using no logical
    /// clock. The caller retains Core; an actual fsync can take unbounded OS time.
    pub async fn flush(
        &mut self,
        core: &mut core::Core<'_>,
        observe: &mut impl FnMut(Progress),
    ) -> Result<(), Error> {
        while !self.ready() {
            let p = std::future::poll_fn(|cx| self.poll(cx, core, true, |_, _, _| false)).await?;
            observe(p)
        }
        Ok(())
    }
    /// Stop admission and join the actual original worker. This is independent of
    /// finite MQ shutdown grace and never claims an interrupted fsync was canceled.
    pub async fn shutdown(&mut self) -> Result<Stopped, Error> {
        self.shutdown_with_core(None).await
    }

    pub(crate) async fn shutdown_with_core(
        &mut self,
        core: Option<&mut core::Core<'_>>,
    ) -> Result<Stopped, Error> {
        // One admitted job and one completion by construction. Preserve that
        // original receipt even when final Core preparation previously failed.
        let mut completion = None;
        let mut duplicate = false;
        let stopped = self
            .worker
            .shutdown(|original| {
                if completion.is_some() {
                    duplicate = true;
                } else {
                    completion = Some(original);
                }
            })
            .await;
        let applied = completion
            .map(|original| self.completion(original, core))
            .transpose();
        self.pages.discard_staged_page();
        let stopped = match (stopped, applied) {
            (Err(worker), Err(completion)) => {
                self.failed = true;
                return Err(Error::Shutdown {
                    completion: Box::new(completion),
                    worker: Box::new(worker.into()),
                });
            }
            (Err(worker), _) => {
                self.failed = true;
                return Err(worker.into());
            }
            (Ok(_), Err(error)) => {
                self.failed = true;
                return Err(error);
            }
            (Ok(stopped), Ok(_)) => stopped,
        };
        if duplicate
            || self.pending.is_some()
            || stopped.namespace != Namespace::Messenger
            || stopped.generation != self.generation
        {
            self.failed = true;
            return Err(Fault::OutcomeUnknown.into());
        }
        if let Some(error) = &stopped.failure {
            self.failed = true;
            return Err(Error::Store(error.clone()));
        }
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests;
