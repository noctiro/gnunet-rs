//! Run one asynchronous PostgreSQL session on the shared cache port.

use super::{RECONNECT_DELAY, Reply, Request, Response};
use crate::cache::{CacheLimits, postgres::Postgres};
use gnunet_postgres_host::{OperationError, Settings};
use std::{io, sync::Arc};
use tokio::{sync::mpsc, time::Instant};

pub(super) async fn run(
    mut input: mpsc::Receiver<Request>,
    output: mpsc::Sender<Reply>,
    settings: Arc<Settings>,
    limits: CacheLimits,
) -> io::Result<()> {
    let mut session = None;
    let mut retry_at = Instant::now();
    let cancelled = loop {
        let Some(request) = input.recv().await else {
            break false;
        };
        if output.is_closed() {
            break false;
        }
        let response = if Instant::now() < retry_at {
            Ok(Response::Skipped)
        } else {
            let database = match session.as_mut() {
                Some(database) => Ok(database),
                None => match Postgres::open(&settings, limits, output.closed()).await {
                    Ok(Some(database)) => Ok(session.insert(database)),
                    Ok(None) => break false,
                    Err(error) => Err(error),
                },
            };
            match database {
                Ok(database) => tokio::select! {
                    biased;
                    () = output.closed() => break true,
                    result = execute(database, request) => result,
                },
                Err(error) => Err(error),
            }
        };
        let reply = match response {
            Ok(response) => Ok(response),
            Err(error) => {
                // Retire the original session before reconnecting. No SQL offer is replayed.
                let error = match session.take() {
                    Some(database) => database.close_after_failure(error).await,
                    None => error,
                };
                retry_at = Instant::now() + RECONNECT_DELAY;
                Err(io::Error::other(error))
            }
        };
        if let Err(rejected) = output.send(reply).await {
            rejected.0?;
            break false;
        }
    };
    if let Some(database) = session {
        let closed = if cancelled {
            database.close_after_cancellation().await
        } else {
            database.close().await
        };
        closed.map_err(io::Error::other)?;
    }
    Ok(())
}

async fn execute(database: &mut Postgres, request: Request) -> Result<Response, OperationError> {
    match request {
        Request::Store { row, now, identity } => {
            database.store(&row, now, identity).await?;
            Ok(Response::Stored)
        }
        Request::Lookup(query) => database.lookup(query).await.map(Response::Rows),
    }
}
