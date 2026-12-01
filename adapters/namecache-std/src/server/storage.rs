//! The cache and its file lease move together during a blocking commit.

use super::PendingMutation;
use crate::files::Files;
use gnunet_namecache::{Cache, Change, Stats};
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, namecache::QUERY_LEN};
use std::{
    future::Future,
    io, mem,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::task::JoinHandle;

#[cfg(test)]
mod tests;

// Bound the file work between opportunities to service the sockets.
const EXPIRY_BATCH: usize = 32;

pub(super) enum Work {
    Request {
        change: Change,
        pending: PendingMutation,
    },
    Expiry {
        cutoff: AbsoluteTime,
    },
}

pub(super) enum CompletedWork {
    Request(PendingMutation),
    Expiry {
        cutoff: AbsoluteTime,
        removed: usize,
    },
}

pub(super) struct Ready {
    pub(super) cache: Cache,
    files: Option<Files>,
}

impl Ready {
    pub(super) fn persistent(&self) -> bool {
        self.files.is_some()
    }
}

struct Completion {
    cache: Cache,
    files: Files,
    outcome: io::Result<CompletedWork>,
}

enum Phase {
    Ready(Ready),
    Committing {
        task: JoinHandle<Completion>,
        stats: Stats,
    },
    Failed(Stats),
}

pub(super) struct Storage(Phase);

impl Storage {
    pub(super) fn new(cache: Cache, files: Option<Files>) -> Self {
        Self(Phase::Ready(Ready { cache, files }))
    }

    pub(super) fn stats(&self) -> Stats {
        match &self.0 {
            Phase::Ready(ready) => ready.cache.stats(),
            Phase::Committing { stats, .. } | Phase::Failed(stats) => *stats,
        }
    }

    pub(super) fn is_ready(&self) -> bool {
        matches!(self.0, Phase::Ready(_))
    }

    pub(super) fn ready_mut(&mut self) -> Result<Option<&mut Ready>, Error> {
        match &mut self.0 {
            Phase::Ready(ready) => Ok(Some(ready)),
            Phase::Committing { .. } => Ok(None),
            Phase::Failed(_) => Err(Error::Closed),
        }
    }

    pub(super) fn submit(&mut self, work: Work) -> Result<(), Error> {
        let stats = self.stats();
        let original = mem::replace(&mut self.0, Phase::Failed(stats));
        let Phase::Ready(Ready {
            mut cache,
            files: Some(files),
        }) = original
        else {
            self.0 = original;
            return Err(Error::Stale);
        };
        let task = tokio::task::spawn_blocking(move || {
            let outcome = match work {
                Work::Request { change, pending } => files
                    .commit(&cache, change)
                    .map(|()| CompletedWork::Request(pending)),
                Work::Expiry { cutoff } => {
                    let mut queries = [[0; QUERY_LEN]; EXPIRY_BATCH];
                    cache
                        .expire_batch(cutoff, &mut queries, |queries| {
                            files.remove_queries(queries)
                        })
                        .map(|removed| CompletedWork::Expiry { cutoff, removed })
                }
            };
            Completion {
                cache,
                files,
                outcome,
            }
        });
        self.0 = Phase::Committing { task, stats };
        Ok(())
    }

    /// Restore the only cache owner before releasing work for acknowledgement.
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<CompletedWork>>> {
        let Phase::Committing { task, stats } = &mut self.0 else {
            return Poll::Ready(Ok(None));
        };
        let completion = ready!(Pin::new(task).poll(cx));
        self.0 = Phase::Failed(*stats);
        let Completion {
            cache,
            files,
            outcome,
        } = completion.map_err(io::Error::other)?;
        let work = outcome?;
        self.0 = Phase::Ready(Ready {
            cache,
            files: Some(files),
        });
        Poll::Ready(Ok(Some(work)))
    }
}
