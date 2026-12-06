//! Transfers cache data across one bounded worker slot, retaining query authority locally.

use super::{Backend, Database};
use gnunet_dht::service::{CacheAction, CacheLookup, CacheRequest, CacheRow, OutputBytes};
use gnunet_types::Error as Fault;
#[cfg(feature = "sqlite")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinHandle};

#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "sqlite")]
mod sqlite;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

#[expect(
    clippy::large_enum_variant,
    reason = "The worker has one request slot; moving an owned row inline avoids an allocation per PUT"
)]
enum Request {
    Store {
        row: CacheRow<OutputBytes>,
        now: u64,
        identity: [u8; 32],
    },
    Lookup(CacheLookup),
}

enum Response {
    Stored,
    Rows(Vec<CacheRow>),
    Skipped,
}

type Reply = io::Result<Response>;

enum Active<'id> {
    Store,
    Lookup(CacheRequest<'id>),
}

pub(crate) enum Completion<'id> {
    Idle,
    Lookup {
        request: CacheRequest<'id>,
        rows: Vec<CacheRow>,
    },
    Failed(io::Error),
}

pub(crate) struct Port<'id> {
    request: Option<mpsc::Sender<Request>>,
    replies: mpsc::Receiver<Reply>,
    active: Option<Active<'id>>,
    worker: Option<Worker>,
}

struct Worker {
    task: JoinHandle<io::Result<()>>,
    #[cfg(feature = "sqlite")]
    stopping: Option<Arc<AtomicBool>>,
}

impl<'id> Port<'id> {
    pub(crate) fn start(backend: &Backend, limits: crate::Limits) -> Option<Self> {
        let Backend::Database(database) = backend else {
            return None;
        };
        let (request, input) = mpsc::channel(1);
        let (output, replies) = mpsc::channel(1);
        let worker = match database {
            #[cfg(feature = "postgres")]
            Database::Postgres(settings) => Worker {
                task: tokio::spawn(postgres::run(
                    input,
                    output,
                    settings.clone(),
                    limits.into(),
                )),
                #[cfg(feature = "sqlite")]
                stopping: None,
            },
            #[cfg(feature = "sqlite")]
            Database::Sqlite(location) => {
                let flag = Arc::new(AtomicBool::new(false));
                let stopping = flag.clone();
                let location = *location;
                let task = tokio::task::spawn_blocking(move || {
                    sqlite::run(input, output, location, limits.into(), flag)
                });
                Worker {
                    task,
                    stopping: Some(stopping),
                }
            }
        };
        Some(Self {
            request: Some(request),
            replies,
            active: None,
            worker: Some(worker),
        })
    }

    pub(crate) fn can_submit(&self) -> bool {
        self.request.is_some() && self.active.is_none()
    }

    pub(crate) fn submit(
        &mut self,
        action: CacheAction<'id>,
        now: u64,
        identity: [u8; 32],
    ) -> Result<(), Fault> {
        if self.active.is_some() {
            return Err(Fault::Conflict);
        }
        let (request, active) = match action {
            CacheAction::Store(row) => (Request::Store { row, now, identity }, Active::Store),
            CacheAction::Lookup(query) => {
                let mut lookup = query.lookup();
                lookup.now = lookup.now.max(now);
                (Request::Lookup(lookup), Active::Lookup(query))
            }
        };
        self.request
            .as_ref()
            .ok_or(Fault::Closed)?
            .try_send(request)
            .map_err(|_| Fault::Closed)?;
        self.active = Some(active);
        Ok(())
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Completion<'id>, Fault>> {
        if self.active.is_none() {
            return Poll::Pending;
        }
        let response = std::task::ready!(self.replies.poll_recv(cx));
        let active = self.active.take().ok_or(Fault::Stale)?;
        Poll::Ready(match (active, response.ok_or(Fault::Closed)?) {
            (Active::Lookup(request), Ok(Response::Rows(rows))) => {
                Ok(Completion::Lookup { request, rows })
            }
            (Active::Store, Ok(Response::Stored)) | (_, Ok(Response::Skipped)) => {
                Ok(Completion::Idle)
            }
            (_, Err(error)) => Ok(Completion::Failed(error)),
            _ => Err(Fault::Conflict),
        })
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.request.is_none()
    }

    pub(crate) fn begin_close(&mut self) {
        #[cfg(feature = "sqlite")]
        if let Some(flag) = self
            .worker
            .as_ref()
            .and_then(|worker| worker.stopping.as_ref())
        {
            flag.store(true, Ordering::Relaxed);
        }
        self.replies.close();
        self.active = None;
        self.request = None;
    }

    pub(crate) fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.begin_close();
        let Some(worker) = self.worker.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let joined = std::task::ready!(Pin::new(&mut worker.task).poll(cx))
            .map_err(io::Error::other)
            .and_then(std::convert::identity);
        self.worker = None;
        // One request can be active. Its reply may already have been queued
        // before we closed the receiver; the joined worker cannot send again.
        let reported = match self.replies.try_recv() {
            Ok(Err(error)) => Err(error),
            _ => Ok(()),
        };
        Poll::Ready(finish_with_cleanup(reported, joined))
    }
}

fn finish_with_cleanup<T>(result: io::Result<T>, cleanup: io::Result<()>) -> io::Result<T> {
    match (result, cleanup) {
        (Err(operation), Err(cleanup)) => {
            Err(io::Error::other(CacheCleanupError { operation, cleanup }))
        }
        (result, cleanup) => cleanup.and(result),
    }
}

#[derive(Debug)]
struct CacheCleanupError {
    operation: io::Error,
    cleanup: io::Error,
}

impl fmt::Display for CacheCleanupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}; cache cleanup: {}", self.operation, self.cleanup)
    }
}

impl std::error::Error for CacheCleanupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.operation)
    }
}

#[cfg(test)]
mod tests;

impl Drop for Port<'_> {
    fn drop(&mut self) {
        self.begin_close();
        if let Some(worker) = &self.worker {
            worker.task.abort();
        }
    }
}
