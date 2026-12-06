//! Own a synchronous SQLite connection away from the DHT reactor.

use super::{RECONNECT_DELAY, Reply, Request, Response, finish_with_cleanup};
use crate::cache::{
    CacheLimits,
    sqlite::{Location, Sqlite},
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::sync::mpsc;

pub(super) fn run(
    mut input: mpsc::Receiver<Request>,
    output: mpsc::Sender<Reply>,
    location: Location,
    limits: CacheLimits,
    stopping: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut session = None;
    let mut retry_at = Instant::now();
    let undelivered = loop {
        let Some(request) = input.blocking_recv() else {
            break Ok(());
        };
        if stopping.load(Ordering::Relaxed) {
            break Ok(());
        }
        let result = if Instant::now() < retry_at {
            Ok(Response::Skipped)
        } else {
            match session {
                Some(ref mut database) => execute(database, request),
                None => Sqlite::open(location, limits, stopping.clone())
                    .and_then(|database| execute(session.insert(database), request)),
            }
        };
        if stopping.load(Ordering::Relaxed) {
            // The progress handler interrupts the current statement on shutdown.
            // A different database error still belongs to the cache operation.
            break match result {
                Err(error)
                    if error.sqlite_error_code()
                        != Some(rusqlite::ErrorCode::OperationInterrupted) =>
                {
                    Err(io::Error::other(error))
                }
                _ => Ok(()),
            };
        }
        let reply = match result {
            Ok(response) => Ok(response),
            Err(error) => {
                let cleanup = close(session.take());
                retry_at = Instant::now() + RECONNECT_DELAY;
                finish_with_cleanup(Err(io::Error::other(error)), cleanup)
            }
        };
        if let Err(rejected) = output.blocking_send(reply) {
            break rejected.0.map(drop);
        }
    };
    finish_with_cleanup(undelivered, close(session))
}

fn close(session: Option<Sqlite>) -> io::Result<()> {
    session.map_or(Ok(()), |database| {
        database.close().map_err(io::Error::other)
    })
}

fn execute(database: &mut Sqlite, request: Request) -> rusqlite::Result<Response> {
    match request {
        Request::Store { row, now, identity } => {
            database.store(&row, now, identity)?;
            Ok(Response::Stored)
        }
        Request::Lookup(query) => database.lookup(query).map(Response::Rows),
    }
}
