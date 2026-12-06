//! One transaction holds the only cache and database owner until settlement.

#[cfg(feature = "postgres")]
use super::postgres;
#[cfg(feature = "sqlite")]
use super::sqlite;
use super::{Cache, Change, PendingMutation, Stats};
use gnunet_wire::official::AbsoluteTime;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::task::JoinHandle;

// Bound retirement work between opportunities to service the sockets.
pub(super) const EXPIRY_BATCH: usize = 32;

pub(super) enum Work {
    Request {
        change: Change,
        pending: PendingMutation,
    },
    Expiry {
        cutoff: AbsoluteTime,
    },
}

pub(in crate::server) enum CompletedWork {
    Request(PendingMutation),
    Expiry {
        cutoff: AbsoluteTime,
        removed: usize,
    },
}

pub(super) enum Transactional {
    #[cfg(feature = "sqlite")]
    Sqlite(Box<sqlite::Sqlite>),
    #[cfg(feature = "postgres")]
    Postgres(Box<postgres::Postgres>),
}

type Settled = (Cache, Transactional, CompletedWork);

pub(super) struct Commit {
    task: JoinHandle<io::Result<Settled>>,
    stats: Stats,
}

impl Commit {
    pub(super) const fn stats(&self) -> Stats {
        self.stats
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Settled>> {
        Pin::new(&mut self.task)
            .poll(cx)
            .map(|result| result.map_err(io::Error::other)?)
    }
}

impl Transactional {
    pub(super) fn submit(self, mut cache: Cache, work: Work, stats: Stats) -> Commit {
        let task = match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(mut backend) => tokio::task::spawn_blocking(move || {
                let completed = backend.run(&mut cache, work)?;
                Ok((cache, Self::Sqlite(backend), completed))
            }),
            #[cfg(feature = "postgres")]
            Self::Postgres(mut backend) => tokio::spawn(async move {
                let completed = backend.run(&mut cache, work).await?;
                Ok((cache, Self::Postgres(backend), completed))
            }),
        };
        Commit { task, stats }
    }

    pub(super) async fn close(self) -> io::Result<()> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite(backend) => tokio::task::spawn_blocking(move || backend.close())
                .await
                .map_err(io::Error::other)?,
            #[cfg(feature = "postgres")]
            Self::Postgres(backend) => backend.close().await,
        }
    }
}
