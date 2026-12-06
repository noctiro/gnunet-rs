//! Local GNS lookup through the original embedded node's private service IPC.

use crate::{GnNode, worker::GnsAccess};
use gnunet_gns_client_host::{BoundedClient, Instance, Limits, MAX_NAME_BYTES, Progress};
use std::{
    fmt,
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

pub use gnunet_gns_client_host::{
    AnswerRecords, Error as ClientError, LocalOptions, LossCause, Parameters, RecordData,
    RecordFlags, RecordType, Reply, ZoneKey, ZoneKeyType,
};

/// Failure to obtain an original GNS reply. A reply with no records is success.
#[derive(Debug)]
pub enum LookupError {
    /// The original worker is not ready or retired while the lookup was pending.
    NotReady,
    /// The wait must be positive and representable by the runtime clock.
    InvalidWait,
    /// The wait elapsed before the service supplied a reply.
    Deadline,
    /// The original IPC connection was lost before a reply arrived.
    Lost(LossCause),
    /// The validated reply could not be retained within available resources.
    Capacity,
    /// The native client refused the operation.
    Client(ClientError),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => f.write_str("the node is not ready for local GNS lookup"),
            Self::InvalidWait => f.write_str("invalid local GNS wait"),
            Self::Deadline => f.write_str("local GNS lookup deadline elapsed"),
            Self::Lost(cause) => write!(f, "local GNS connection lost: {cause:?}"),
            Self::Capacity => f.write_str("no storage available for local GNS reply"),
            Self::Client(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LookupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Lost(LossCause::Io(error)) => Some(error),
            Self::Lost(LossCause::Protocol(error) | LossCause::Resource(error)) => Some(error),
            _ => None,
        }
    }
}

impl From<ClientError> for LookupError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl GnNode {
    /// Look up one name from the caller's explicit public zone using official
    /// GNS IPC. Run this future on a Tokio runtime with I/O and time enabled.
    /// Dropping it retires the original connection and its pending query.
    /// Stopping the node also retires any pending lookup.
    /// The returned reply owns its frame and can outlive this node.
    ///
    /// # Errors
    /// Returns the original connection, lookup, resource or deadline failure.
    pub async fn lookup_gns(
        &self,
        parameters: Parameters,
        name: &[u8],
        wait: Duration,
    ) -> Result<Reply, LookupError> {
        let deadline = if wait.is_zero() {
            return Err(LookupError::InvalidWait);
        } else {
            Instant::now()
                .checked_add(wait)
                .ok_or(LookupError::InvalidWait)?
        };
        let GnsAccess {
            source,
            mut running,
        } = self.0.gns()?.ok_or(LookupError::NotReady)?;
        let mut instance = Instance::new();
        let mut limits = Limits::default();
        limits.output.frames = 1;
        let mut client = BoundedClient::<1, MAX_NAME_BYTES>::new(&mut instance, source, limits)?;
        client.lookup(parameters, name)?;
        let mut retired = pin!(running.changed());
        loop {
            let progress = poll_fn(|cx| {
                if retired.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(LookupError::NotReady));
                }
                client.poll(cx, Some(deadline)).map_err(LookupError::from)
            })
            .await?;
            match progress {
                Progress::Answer(answer) => return Ok(answer.into_reply()),
                Progress::Refused { reason, .. } => return Err(ClientError::from(reason).into()),
                Progress::Capacity(_) => return Err(LookupError::Capacity),
                Progress::ConnectRetry { error, .. } => return Err(ClientError::from(error).into()),
                Progress::Unavailable(error) => return Err(error.into()),
                Progress::Lost { cause, .. } => return Err(LookupError::Lost(cause)),
                Progress::WaitDeadline => return Err(LookupError::Deadline),
                Progress::Closed => return Err(LookupError::Lost(LossCause::Closed)),
                Progress::Connected(_)
                | Progress::Written { .. }
                | Progress::Ignored(_)
                | Progress::Activity { .. } => {}
            }
        }
    }
}
