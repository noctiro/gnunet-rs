use super::{OperationError, Session};
use std::{future, io, time::Duration};
use tokio::task::JoinHandle;

fn retired(error: OperationError, driver: JoinHandle<()>) -> Session {
    Session {
        live: Err(error),
        driver,
        timeout: Duration::from_secs(1),
        writer_lock: Some(1),
    }
}

#[test]
fn deliberate_close_accepts_only_cancellation_before_commit() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let driver = tokio::spawn(future::pending());
            let original_driver = driver.abort_handle();
            driver.abort();
            let stopped = retired(OperationError::cancelled("read", false), driver);
            assert!(stopped.close_after_cancellation().await.is_ok());
            assert!(original_driver.is_finished());

            let strict = retired(
                OperationError::cancelled("transaction", false),
                tokio::spawn(async {}),
            );
            assert!(strict.close().await.is_err());

            let committing = retired(
                OperationError::cancelled("commit", true),
                tokio::spawn(async {}),
            );
            assert!(matches!(
                committing.close_after_cancellation().await,
                Err(error) if error.commit_unknown()
            ));

            let failed = retired(OperationError::timeout("read"), tokio::spawn(async {}));
            assert!(matches!(
                failed.close_after_cancellation().await,
                Err(error) if error.to_string().contains("deadline expired")
            ));
        });
    Ok(())
}

#[test]
#[expect(
    clippy::panic,
    reason = "The simulated socket driver must fail its join"
)]
fn failed_join_preserves_primary_error() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let operation = OperationError::timeout("read");
            let driver = tokio::spawn(async { panic!("driver failed") });
            let failed = retired(operation.clone(), driver)
                .close_after_failure(operation)
                .await;
            let message = failed.to_string();
            assert!(message.starts_with("PostgreSQL read: deadline expired"));
            assert!(
                message.contains("cleanup: PostgreSQL join driver: connection driver panicked")
            );
            assert!(!message.contains("driver failed"));
        });
    Ok(())
}
