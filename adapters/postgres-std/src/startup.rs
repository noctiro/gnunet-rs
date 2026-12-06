//! Own dialing and server configuration until the session is ready to use.

use super::{Error, Live, OperationError, Session, Settings};
use std::{
    error::Error as _,
    future::poll_fn,
    io,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{self, Instant},
};
use tokio_postgres::NoTls;

impl Session {
    /// Establish one connection within the checked startup deadline.
    ///
    /// # Errors
    /// Returns a timeout or a redacted connection failure.
    pub async fn connect(settings: &Settings) -> Result<Self, Error> {
        let startup = Startup::dial(settings).await?;
        let result = startup.configure().await;
        startup.finish(result).await
    }

    /// Connect unless the caller's stop signal becomes ready.
    ///
    /// A stopped attempt returns `None` once any original driver is joined.
    ///
    /// # Errors
    /// Returns a redacted connection failure or failed driver cleanup.
    pub async fn connect_cancellable(
        settings: &Settings,
        stop: impl Future<Output = ()>,
    ) -> Result<Option<Self>, OperationError> {
        let mut stop = pin!(stop);
        let Some(startup) = until_stop(stop.as_mut(), Startup::dial(settings)).await else {
            return Ok(None);
        };
        let startup = startup.map_err(connect_failure)?;
        match until_stop(stop.as_mut(), startup.configure()).await {
            Some(result) => startup
                .finish(result)
                .await
                .map(Some)
                .map_err(connect_failure),
            None => startup.abort().await.map(|()| None),
        }
    }
}

struct Startup {
    live: Live,
    driver: JoinHandle<()>,
    timeout: Duration,
    before: Instant,
}

impl Startup {
    async fn dial(settings: &Settings) -> Result<Self, Error> {
        let timeout = settings.operation_timeout();
        let before = Instant::now() + timeout;
        time::timeout_at(before, async {
            let config = settings.config();
            let (client, driver) = if let Some(tls) = settings.tls().await? {
                let (client, connection) = config.connect(tls).await.map_err(connection_error)?;
                (client, drive(connection))
            } else {
                let (client, connection) = config.connect(NoTls).await.map_err(connection_error)?;
                (client, drive(connection))
            };
            // After spawning the driver, return its join owner without suspending.
            Ok(Self {
                live: Live {
                    client,
                    abort: driver.abort_handle(),
                },
                driver,
                timeout,
                before,
            })
        })
        .await
        .map_err(|_| Error::ConnectTimeout)?
    }

    async fn configure(&self) -> Result<(), Error> {
        let millis = self.timeout.as_millis().to_string();
        time::timeout_at(
            self.before,
            self.live.client.query_one(
                "SELECT pg_catalog.set_config('search_path', 'pg_catalog', false), \
                    pg_catalog.set_config('statement_timeout', $1, false), \
                    pg_catalog.set_config('lock_timeout', $1, false), \
                    pg_catalog.set_config('synchronous_commit', 'on', false)",
                &[&millis],
            ),
        )
        .await
        .map_err(|_| Error::ConnectTimeout)?
        .map(|_| ())
        .map_err(connection_error)
    }

    async fn finish(self, initialized: Result<(), Error>) -> Result<Session, Error> {
        let Err(startup) = initialized else {
            return Ok(self.into_session());
        };
        match self.abort().await {
            Ok(()) => Err(startup),
            Err(cleanup) => Err(Error::StartupCleanup {
                startup: Box::new(startup),
                cleanup,
            }),
        }
    }

    fn into_session(self) -> Session {
        Session {
            live: Ok(self.live),
            driver: self.driver,
            timeout: self.timeout,
            writer_lock: None,
        }
    }

    async fn abort(self) -> Result<(), OperationError> {
        self.into_session().join().await
    }
}

async fn until_stop<T>(
    mut stop: Pin<&mut impl Future<Output = ()>>,
    work: impl Future<Output = T>,
) -> Option<T> {
    let mut work = pin!(work);
    poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
            Poll::Ready(None)
        } else {
            work.as_mut().poll(cx).map(Some)
        }
    })
    .await
}

fn connect_failure(error: Error) -> OperationError {
    OperationError::new("connect", error)
}

fn connection_error(error: tokio_postgres::Error) -> Error {
    // Driver errors can retain the supplied connection parameters and server text.
    Error::Connect {
        state: error.code().cloned(),
        io: error
            .source()
            .and_then(|cause| cause.downcast_ref::<io::Error>())
            .map(io::Error::kind),
    }
}

fn drive(
    connection: impl Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
) -> JoinHandle<()> {
    // Client queries observe connection termination. Do not log server or
    // authentication text from the background task.
    tokio::spawn(async move {
        drop(connection.await);
    })
}

#[cfg(test)]
mod tests;
