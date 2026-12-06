//! One explicit storage owner selected before the first NAMESTORE client.

#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod sql;

use gnunet_namestore::{Core, StageView};
use gnunet_namestore_storage::database::Selection;
use gnunet_snapshot_host::{backend, worker as disk};
use gnunet_types::Error as Fault;
use std::{
    fmt,
    future::poll_fn,
    sync::Arc,
    task::{Context, Poll},
};

/// The original storage mutation identity, scoped to its writer instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Job(JobId);

#[derive(Clone, Debug, Eq, PartialEq)]
enum JobId {
    Snapshot(disk::Job),
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Sql(sql::JobId),
}

/// Original persistence failure without authority data.
#[derive(Clone, Debug)]
pub enum Failure {
    /// Native snapshot operation failure.
    Snapshot(Arc<backend::Failure>),
    /// PostgreSQL transaction operation failure.
    #[cfg(feature = "postgres")]
    Postgres(gnunet_namestore_storage::database::postgres::Error),
    /// Native SQLite transaction operation failure.
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<gnunet_namestore_storage::database::sqlite::Error>),
}

impl Failure {
    /// Whether the original commit may have changed the persisted inventory.
    #[must_use]
    pub fn commit_unknown(&self) -> bool {
        match self {
            Self::Snapshot(cause) => cause.exposure == backend::Exposure::Unknown,
            #[cfg(feature = "postgres")]
            Self::Postgres(cause) => cause.commit_unknown(),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(cause) => cause.commit_unknown(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot(cause) => cause.fmt(f),
            #[cfg(feature = "postgres")]
            Self::Postgres(cause) => cause.fmt(f),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(cause) => cause.fmt(f),
        }
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Snapshot(cause) => Some(cause.as_ref()),
            #[cfg(feature = "postgres")]
            Self::Postgres(cause) => Some(cause),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(cause) => Some(cause.as_ref()),
        }
    }
}

/// Successful generation or original failed mutation from the worker.
pub struct Completion(Job, Result<u64, Failure>);

impl Completion {
    /// Consume this completion together with its original admission identity.
    pub fn into_parts(self) -> (Job, Result<u64, Failure>) {
        (self.0, self.1)
    }
}

/// Joined storage owner and its last known physical state.
#[derive(Debug)]
pub struct Stopped {
    /// Last definitely acknowledged commit.
    pub generation: u64,
    /// Attempted persistence operations settled by this writer.
    pub completed: u64,
    /// Original operation failure, if any.
    pub failure: Option<Failure>,
}

/// Service inventory, writer and diagnostics recovered before accepting IPC.
pub struct Started {
    /// Validated original authority inventory.
    pub core: Core,
    /// The exclusive original writer.
    pub worker: Worker,
    /// Last persisted generation.
    pub generation: u64,
    /// Previously interrupted file operations settled during recovery.
    pub recovered_temporaries: usize,
}

/// At most one admitted NAMESTORE mutation with one original completion.
pub struct Worker(Writer);

enum Writer {
    Snapshot {
        worker: disk::Worker,
        maximum: usize,
    },
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Sql {
        worker: Box<sql::Worker>,
        format: &'static str,
    },
}

impl Worker {
    /// Start a NAMESTORE snapshot writer with its validated body bound.
    ///
    /// # Errors
    /// Refuses another namespace, invalid bound, or failed native thread start.
    pub fn start(store: backend::Store, maximum: usize) -> Result<Self, crate::Error> {
        if store.namespace() != backend::Namespace::Namestore {
            return Err(Fault::PermissionDenied.into());
        }
        if !(gnunet_namestore_storage::MIN_BODY_BYTES..=gnunet_namestore_storage::MAX_BODY_BYTES)
            .contains(&maximum)
        {
            return Err(Fault::Capacity.into());
        }
        Ok(Self(Writer::Snapshot {
            worker: disk::Worker::start(store)?,
            maximum,
        }))
    }

    /// Open the selected store under the existing exclusive lease and start its sole writer.
    ///
    /// # Errors
    /// Returns an original startup, recovery, or worker ownership failure.
    pub async fn recover(selection: Selection) -> Result<Started, Box<dyn std::error::Error>> {
        match selection {
            Selection::Snapshot(options) => {
                let database = options.recover()?;
                let recovered_temporaries = database.recovered_temporaries();
                let (core, store) = database.into_parts();
                let generation = store.generation();
                let worker = Self::start(store, options.body_bytes())?;
                Ok(Started {
                    core,
                    worker,
                    generation,
                    recovered_temporaries,
                })
            }
            #[cfg(feature = "postgres")]
            Selection::Postgres(options) => {
                let (core, owner) = options.recover().await?;
                let generation = owner.generation();
                Ok(Started {
                    core,
                    worker: Self(Writer::Sql {
                        worker: Box::new(sql::start_postgres(owner)),
                        format: "postgres-v1",
                    }),
                    generation,
                    recovered_temporaries: 0,
                })
            }
            #[cfg(feature = "sqlite")]
            Selection::Sqlite(options) => {
                let (core, generation, worker) = sql::start_sqlite(options).await?;
                Ok(Started {
                    core,
                    worker: Self(Writer::Sql {
                        worker: Box::new(worker),
                        format: "sqlite-v1",
                    }),
                    generation,
                    recovered_temporaries: 0,
                })
            }
            _ => Err("selected NAMESTORE database is not enabled in this service build".into()),
        }
    }

    /// The owner's selected persistence format identifier.
    #[must_use]
    pub const fn format(&self) -> &'static str {
        match self.0 {
            Writer::Snapshot { .. } => "rust-marked-snapshot-v1",
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { format, .. } => format,
        }
    }

    pub(crate) fn available(&self) -> bool {
        match &self.0 {
            Writer::Snapshot { worker, .. } => worker.available(),
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { worker, .. } => worker.available(),
        }
    }

    pub(crate) fn submit(&mut self, generation: u64, stage: &StageView<'_>) -> Result<Job, Fault> {
        match &mut self.0 {
            Writer::Snapshot { worker, maximum } => {
                let body = gnunet_namestore_storage::encode_snapshot(stage.after, *maximum)?;
                worker
                    .submit(generation, body)
                    .map(|job| Job(JobId::Snapshot(job)))
                    .map_err(|(error, _)| error)
            }
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { worker, .. } => worker.submit(generation, stage.persistence()),
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Completion>, Fault>> {
        match &mut self.0 {
            Writer::Snapshot { worker, .. } => worker.poll(cx).map_ok(|item| {
                item.map(|completion| {
                    let (job, result) = completion.into_parts();
                    let outcome = result
                        .map(|receipt| receipt.generation())
                        .map_err(Failure::Snapshot);
                    Completion(Job(JobId::Snapshot(job)), outcome)
                })
            }),
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { worker, .. } => worker.poll(cx),
        }
    }

    pub(crate) fn request_stop(&mut self) {
        match &mut self.0 {
            Writer::Snapshot { worker, .. } => worker.request_stop(),
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { worker, .. } => worker.request_stop(),
        }
    }

    pub(crate) fn poll_join(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stopped, Fault>> {
        match &mut self.0 {
            Writer::Snapshot { worker, .. } => worker.poll_join(cx).map_ok(|stopped| Stopped {
                generation: stopped.generation,
                completed: stopped.completed,
                failure: stopped.failure.map(Failure::Snapshot),
            }),
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Writer::Sql { worker, .. } => worker.poll_join(cx),
        }
    }

    /// Drain original persistence and join, including after failed server construction.
    ///
    /// # Errors
    /// Returns the first unknown outcome or native writer join failure.
    pub async fn shutdown(
        &mut self,
        mut observe: impl FnMut(Completion),
    ) -> Result<Stopped, Fault> {
        self.request_stop();
        let mut first = None;
        loop {
            match poll_fn(|cx| self.poll(cx)).await {
                Ok(Some(completion)) => observe(completion),
                Ok(None) => break,
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        let stopped = poll_fn(|cx| self.poll_join(cx)).await?;
        first.map_or(Ok(stopped), Err)
    }
}
