//! Terminal parent notification for a Windows SERVICE entry point.
use gnunet_service_startup::{ReadyStatus, ReadyWriter};
use std::{error::Error, fmt, io, time::Duration};

const FAILURE_NOTIFICATION_LIMIT: Duration = Duration::from_secs(5);
type Failure = Box<dyn Error>;

/// Notify the original parent of a failed startup if no status was admitted.
/// Run on the Windows service runtime with I/O and time enabled, after the
/// successful readiness future has ended. Consumes the writer even if a
/// prior intent prevents a second notification. Submission is not a receipt.
///
/// A service with its own cleanup report can record the returned error there.
/// The caller must already have a startup failure to report.
pub async fn notify_startup_failure(ready: Option<ReadyWriter>) -> Result<(), Failure> {
    let Some(mut writer) = ready.filter(|writer| writer.intent().is_none()) else {
        return Ok(());
    };
    tokio::time::timeout(
        FAILURE_NOTIFICATION_LIMIT,
        writer.signal(ReadyStatus::InitializationFailed),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "failure notification deadline"))??;
    Ok(())
}

/// Close the original readiness writer at the end of a Windows service run.
/// Only a failed run attempts a terminal notification. Complete cleanup and
/// retain diagnostics in `result` first, so their failures can trigger it too.
/// Any independent notification error is reported alongside the original cause.
pub async fn finish_startup<T>(
    result: Result<T, Failure>,
    ready: Option<ReadyWriter>,
) -> Result<T, Failure> {
    let Err(original) = result else {
        return result;
    };
    match notify_startup_failure(ready).await {
        Ok(()) => Err(original),
        Err(notification) => Err(Box::new(NotificationFailure {
            original,
            notification,
        })),
    }
}

#[derive(Debug)]
struct NotificationFailure {
    original: Failure,
    notification: Failure,
}

impl fmt::Display for NotificationFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{}; independent parent notification: {}",
            self.original, self.notification
        )
    }
}

impl Error for NotificationFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.original.as_ref())
    }
}
