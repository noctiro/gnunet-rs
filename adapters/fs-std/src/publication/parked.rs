use super::{Failure, Manifest, PersistedTask, Task, codec, empty_failure, model};
use crate::durable::store::{RecordView, Store};

/// An original publication journal kept exclusively locked without its
/// decoded plan, typed history or reusable frame buffer.
#[must_use]
pub struct ParkedTask {
    store: Store,
}

/// The original manifest frame, re-read against the digest of a journal whose
/// manifest was already validated under this same lock.
pub(super) struct RetainedManifestRecord<'a>(RecordView<'a>);
impl<'a> RetainedManifestRecord<'a> {
    pub(super) fn into_record(self) -> RecordView<'a> {
        self.0
    }
}

impl ParkedTask {
    fn new(mut store: Store) -> Self {
        store.release_scratch();
        Self { store }
    }

    pub(super) fn from_task(task: Task) -> Self {
        Self::new(task.store)
    }

    /// Original random physical journal identity.
    #[must_use]
    pub fn task_id(&self) -> &[u8; 32] {
        self.store.task_id()
    }

    /// Reload the original checked records through the retained descriptors.
    /// No pathname reopen, tail recovery, payload read or native request occurs.
    /// On failure the store and lock are released.
    pub fn activate(self) -> Result<Task, Box<Failure>> {
        activate(self.store)
    }
}

impl PersistedTask {
    pub(super) fn activate(self) -> Result<Task, Box<Failure>> {
        drop(self.manifest);
        activate(self.store)
    }

    pub(super) fn park(self) -> (ParkedTask, Manifest) {
        (ParkedTask::new(self.store), self.manifest.into_inner())
    }
}

fn activate(mut store: Store) -> Result<Task, Box<Failure>> {
    let record = model::manifest_record(&mut store).map_err(empty_failure)?;
    let manifest = codec::reload_manifest(RetainedManifestRecord(record))
        .map_err(|error| empty_failure(error.into()))?;
    let state = model::State::replay(&mut store, manifest).map_err(empty_failure)?;
    Ok(Task {
        store,
        state,
        active: false,
    })
}
