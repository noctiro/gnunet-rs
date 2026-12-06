//! Transaction settlement and cancellation on an original PostgreSQL session.
use gnunet_config::Configuration;
use gnunet_postgres_host::{OperationError, Outcome, Session, Settings};
use std::{cell::Cell, error::Error, future, io, pin::pin, task::Poll, time::Duration};
use tokio_postgres::Client;

async fn count(client: &Client) -> Result<i64, OperationError> {
    let row = client
        .query_one("SELECT count(*) FROM pg_temp.turns", &[])
        .await
        .map_err(|error| OperationError::database("test-count", error))?;
    row.try_get(0)
        .map_err(|error| OperationError::database("test-count", error))
}

#[test]
#[ignore = "requires GNUNET_TEST_POSTGRES_DSN for a disposable PostgreSQL database"]
fn original_session_settles_or_retires() -> Result<(), Box<dyn Error>> {
    let dsn = std::env::var("GNUNET_TEST_POSTGRES_DSN")
        .map_err(|_| io::Error::other("set GNUNET_TEST_POSTGRES_DSN to a disposable database"))?;
    let mut configuration = Configuration::default();
    configuration.set_value(b"postgres-test", b"CONFIG", Some(dsn.as_bytes()))?;
    let settings = Settings::read(&configuration, b"postgres-test")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut session = Session::connect(&settings).await?;
        session.write(async |db| {
            db.batch_execute("CREATE TEMP TABLE turns (value integer NOT NULL)").await
                .map_err(|error| OperationError::database("test-create", error))?;
            Ok(Outcome::Changed(()))
        }).await?;
        for (outcome, expected) in [(Outcome::Unchanged(()), 0), (Outcome::Changed(()), 1)] {
            session.write(async |db| {
                db.execute("INSERT INTO pg_temp.turns VALUES (1)", &[]).await
                    .map_err(|error| OperationError::database("test-insert", error))?;
                Ok(outcome)
            }).await?;
            if session.read(count).await? != expected {
                return Err("transaction result did not reflect its settlement".into());
            }
        }

        // Cancel after the server applied SQL in the transaction, before COMMIT
        // could be submitted. A second operation cannot reuse that session.
        let inserted = Cell::new(false);
        {
            let mut turn = pin!(session.write(async |db| {
                db.execute("INSERT INTO pg_temp.turns VALUES (2)", &[]).await
                    .map_err(|error| OperationError::database("test-insert-before-cancel", error))?;
                inserted.set(true);
                future::pending::<Result<Outcome<()>, OperationError>>().await
            }));
            tokio::time::timeout(Duration::from_secs(3), future::poll_fn(|cx| {
                match turn.as_mut().poll(cx) {
                    Poll::Ready(result) => Poll::Ready(result),
                    Poll::Pending if inserted.get() => Poll::Ready(Ok(())),
                    Poll::Pending => Poll::Pending,
                }
            })).await??;
        }
        let result = session.read(count).await;
        if !matches!(result, Err(error) if !error.commit_unknown() && error.to_string().contains("cancelled")) {
            return Err("cancelled turn did not retire its original session before COMMIT".into());
        }
        session.close_after_cancellation().await?;
        Ok(())
    })
}
