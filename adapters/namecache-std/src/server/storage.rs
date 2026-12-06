//! Owns the cache and separates immediate changes from transactional work.

use super::{LocalStorage, PendingMutation};
use gnunet_namecache::{Cache, Change, Limits, Stats};
use gnunet_types::Error;
use gnunet_wire::official::AbsoluteTime;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use std::task::{Context, Poll, ready};
use std::{io, mem};

mod flat;
#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(test)]
mod tests;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod transaction;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(super) use transaction::CompletedWork;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use transaction::{Commit, Transactional, Work};

pub(super) struct Ready {
    pub(super) cache: Cache,
    backend: Backend,
}

enum Backend {
    Memory,
    Flat(Box<flat::Flat>),
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    Transactional(Transactional),
}

enum Phase {
    Ready(Ready),
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    Committing(Commit),
    Failed(Stats),
}

pub(super) struct Storage(Phase);

impl Storage {
    pub(super) fn memory(cache: Cache) -> Self {
        Self::ready(cache, Backend::Memory)
    }

    fn ready(cache: Cache, backend: Backend) -> Self {
        Self(Phase::Ready(Ready { cache, backend }))
    }

    pub(super) async fn open_local(
        backend: LocalStorage,
        limits: Limits,
        now: AbsoluteTime,
    ) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || match backend {
            LocalStorage::Flat(path) => flat::Flat::open(&path, limits, now)
                .map(|(owner, cache)| Self::ready(cache, Backend::Flat(Box::new(owner)))),
            #[cfg(feature = "sqlite")]
            LocalStorage::Sqlite(path) => {
                sqlite::Sqlite::open(&path, limits, now).map(|(owner, cache)| {
                    Self::ready(
                        cache,
                        Backend::Transactional(Transactional::Sqlite(Box::new(owner))),
                    )
                })
            }
        })
        .await
        .map_err(io::Error::other)?
    }

    #[cfg(feature = "postgres")]
    pub(super) async fn open_postgres(
        settings: &gnunet_postgres_host::Settings,
        limits: gnunet_namecache::Limits,
        now: AbsoluteTime,
    ) -> io::Result<Self> {
        let (backend, cache) = postgres::Postgres::open(settings, limits, now).await?;
        Ok(Self::ready(
            cache,
            Backend::Transactional(Transactional::Postgres(Box::new(backend))),
        ))
    }

    pub(super) fn stats(&self) -> Stats {
        match &self.0 {
            Phase::Ready(ready) => ready.cache.stats(),
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            Phase::Committing(commit) => commit.stats(),
            Phase::Failed(stats) => *stats,
        }
    }

    pub(super) fn is_ready(&self) -> bool {
        matches!(self.0, Phase::Ready(_))
    }

    pub(super) async fn close(&mut self) -> io::Result<()> {
        let stats = self.stats();
        let Ready { cache, backend } = match mem::replace(&mut self.0, Phase::Failed(stats)) {
            Phase::Ready(ready) => ready,
            Phase::Failed(_) => return Ok(()),
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            turn @ Phase::Committing(_) => {
                self.0 = turn;
                return Err(io::ErrorKind::WouldBlock.into());
            }
        };
        match backend {
            Backend::Memory => Ok(()),
            Backend::Flat(backend) => tokio::task::spawn_blocking(move || backend.close(&cache))
                .await
                .map_err(io::Error::other)?,
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            Backend::Transactional(backend) => backend.close().await,
        }
    }

    pub(super) fn ready_mut(&mut self) -> Result<Option<&mut Ready>, Error> {
        match &mut self.0 {
            Phase::Ready(ready) => Ok(Some(ready)),
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            Phase::Committing(_) => Ok(None),
            Phase::Failed(_) => Err(Error::Closed),
        }
    }

    /// Return an immediate receipt or retain it with the submitted transaction.
    pub(super) fn record(
        &mut self,
        change: Change,
        pending: PendingMutation,
    ) -> Result<Option<PendingMutation>, Error> {
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let _ = change;
        let ready = self.ready_mut()?.ok_or(Error::NotReady)?;
        match &mut ready.backend {
            Backend::Memory => {}
            Backend::Flat(owner) => owner.mark_dirty(),
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            Backend::Transactional(_) => {
                self.submit(Work::Request { change, pending })?;
                return Ok(None);
            }
        }
        Ok(Some(pending))
    }

    /// Return the inline removal count or report that a database batch is in flight.
    pub(super) fn expire(&mut self, cutoff: AbsoluteTime) -> Result<Option<usize>, Error> {
        let ready = self.ready_mut()?.ok_or(Error::NotReady)?;
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if matches!(ready.backend, Backend::Transactional(_)) {
            self.submit(Work::Expiry { cutoff })?;
            return Ok(None);
        }
        let count = ready.cache.expire_before(cutoff);
        if count != 0
            && let Backend::Flat(owner) = &mut ready.backend
        {
            owner.mark_dirty();
        }
        Ok(Some(count))
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn submit(&mut self, work: Work) -> Result<(), Error> {
        let stats = self.stats();
        let original = mem::replace(&mut self.0, Phase::Failed(stats));
        let Phase::Ready(Ready {
            cache,
            backend: Backend::Transactional(backend),
        }) = original
        else {
            self.0 = original;
            return Err(Error::Stale);
        };
        self.0 = Phase::Committing(backend.submit(cache, work, stats));
        Ok(())
    }

    /// Restore the only cache owner before releasing work for acknowledgement.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<CompletedWork>>> {
        let Phase::Committing(commit) = &mut self.0 else {
            return Poll::Ready(Ok(None));
        };
        let completion = ready!(commit.poll(cx));
        self.0 = Phase::Failed(commit.stats());
        let (cache, backend, work) = completion?;
        self.0 = Phase::Ready(Ready {
            cache,
            backend: Backend::Transactional(backend),
        });
        Poll::Ready(Ok(Some(work)))
    }
}
