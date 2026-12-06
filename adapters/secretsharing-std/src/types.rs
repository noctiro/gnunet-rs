use gnunet_client_host::ConnectError;
use gnunet_secretsharing_decrypt_host as decrypt;
use gnunet_service_runtime::{accepted::SocketEvent, service::PeerAddress};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{MAX_MESSAGE_SIZE, secretsharing as ipc};
use std::{fmt, time::Duration};
/// Actual original native/protocol/owner failure, without private frame logging.
#[derive(Debug)]
pub enum Error {
    /// Actual accepted socket IO error.
    Io(std::io::Error),
    /// Shared configuration, clock or Resolver error.
    Native(ConnectError),
    /// Actual installed native decrypt owner refusal/source/math error.
    Decrypt(decrypt::Error),
    /// Explicit resource/time/wire refusal.
    Protocol(Fault),
    /// Actual singleton share generation failure.
    Math(gnunet_secretsharing::Error),
    /// Client EOF before its complete original response; no peer result implied.
    Eof,
    /// One original MQ cannot adopt a second operation.
    DuplicateRequest,
}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<ConnectError> for Error {
    fn from(e: ConnectError) -> Self {
        Self::Native(e)
    }
}
impl From<decrypt::Error> for Error {
    fn from(e: decrypt::Error) -> Self {
        Self::Decrypt(e)
    }
}
impl From<gnunet_secretsharing::Error> for Error {
    fn from(e: gnunet_secretsharing::Error) -> Self {
        Self::Math(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Native(e) => e.fmt(f),
            Self::Decrypt(e) => e.fmt(f),
            Self::Protocol(e) => e.fmt(f),
            Self::Math(e) => e.fmt(f),
            Self::Eof => f.write_str("original SS client EOF before complete782/783"),
            Self::DuplicateRequest => f.write_str("one original SS MQ accepts one780 or781 only"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Native(e) => Some(e),
            Self::Decrypt(e) => Some(e),
            Self::Protocol(e) => Some(e),
            Self::Math(e) => Some(e),
            _ => None,
        }
    }
}
/// Finite native admission/resource policies, separate from standard wire data.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Original IPC owners, including queued requests and output/cleanup debt.
    pub clients: usize,
    /// Simultaneous admitted original780/781 operations through whole output.
    pub operations: usize,
    /// Conservative allocation reservation per original generation/decrypt operation.
    pub operation_bytes: usize,
    /// Aggregate service metadata/buffer/operation reservation.
    pub total_retained_bytes: usize,
    /// Complete frame cap, from a singleton decrypt request to the official maximum.
    pub frame_bytes: usize,
    /// Maximum offered accepted socket syscall quantum.
    pub io_slice_bytes: usize,
    /// Admission to complete initial request target, never renewed.
    pub first_input: Duration,
    /// First positive byte to complete frame target, never renewed.
    pub partial_input: Duration,
    /// Admission to complete response whole bound, capped by the original780/781 deadline.
    pub operation: Duration,
    /// Queue through whole782/783 write bound, capped by the original whole bound.
    pub output: Duration,
    /// Explicit ABI for the share's actual memcpy'd uint16 original indices.
    pub index_order: decrypt::IndexOrder,
    /// Decryption math and request resource limits.
    pub decrypt: decrypt::Limits,
}
impl Default for Limits {
    fn default() -> Self {
        let decrypt = decrypt::Limits::default();
        Self {
            clients: 16,
            operations: 8,
            operation_bytes: decrypt.retained_bytes,
            total_retained_bytes: 512 << 20,
            frame_bytes: MAX_MESSAGE_SIZE,
            io_slice_bytes: MAX_MESSAGE_SIZE,
            first_input: Duration::from_secs(30),
            partial_input: Duration::from_secs(15),
            operation: Duration::from_secs(300),
            output: Duration::from_secs(15),
            index_order: decrypt::IndexOrder::native(),
            decrypt,
        }
    }
}
impl Limits {
    /// Validate impossible profiles before normal source/crypto admission.
    pub fn validate(self) -> Result<(), Error> {
        self.decrypt.validate()?;
        if self.clients == 0
            || self.clients > 65536
            || self.operations == 0
            || self.operations > self.clients
            || self.operation_bytes < self.decrypt.retained_bytes
            || self.total_retained_bytes < self.operation_bytes
            || !(ipc::SINGLETON_DECRYPT_FRAME_SIZE..=MAX_MESSAGE_SIZE).contains(&self.frame_bytes)
            || self.decrypt.frame_bytes < self.frame_bytes
            || self.io_slice_bytes == 0
        {
            return Err(Fault::InvalidInput.into());
        }
        self.frame_bytes.checked_mul(8).ok_or(Fault::Overflow)?;
        for duration in [
            self.first_input,
            self.partial_input,
            self.operation,
            self.output,
        ] {
            if duration.is_zero()
                || duration.as_micros() >= u128::from(u64::MAX)
                || std::time::Instant::now().checked_add(duration).is_none()
            {
                return Err(Fault::InvalidInput.into());
            }
        }
        Ok(())
    }
}
/// Original generation facts; no scalar, polynomial or783 is formatted.
#[derive(Debug)]
pub struct GenerateFacts {
    /// Exact original session context, never used as a random seed.
    pub session: [u8; 64],
    /// Original absolute communication start hint.
    pub start: u64,
    /// Original absolute deadline, capped by original service admission.
    pub deadline: u64,
    /// Public peer identity derived from the configured Ed25519 private key.
    pub identity: [u8; 32],
    /// First actual entropy provider failure, without secret bytes.
    pub entropy_error: Option<getrandom::Error>,
    /// A share was formed and released after the requested start time.
    pub completed: bool,
}
/// One original IPC terminal report; no private share/plaintext is formatted.
#[derive(Debug, Default)]
pub struct ClientReport {
    /// First actual original IPC/owner failure.
    pub primary: Option<Error>,
    /// Independent source retirement/report invariant error.
    pub cleanup: Option<Error>,
    /// Actual original complete780/781 admissions, at most1.
    pub requests: u64,
    /// Actual operation quota admitted, distinct from a merely queued request.
    pub operation_admitted: bool,
    /// Actual original native generation/decrypt owner constructed.
    pub owner_started: bool,
    /// Actual whole local782/783 writes, never a client callback ACK.
    pub results_written: u64,
    /// Actual completed singleton/threshold math, distinct from IPC output.
    pub mathematical_done: bool,
    /// Actual total accepted IPC read/write bytes.
    pub bytes: (u64, u64),
    /// Original response total extent and real written prefix.
    pub response: (usize, usize),
    /// Real original source diagnostics after physical retirement.
    pub decrypt: Option<decrypt::Report>,
    /// Original generation source/math facts after physical close.
    pub generate: Option<GenerateFacts>,
    /// Original request selected standard generation rather than decryption.
    pub generating: bool,
    /// Actual complete frame received, independent of semantic admission.
    pub input_complete: bool,
    /// Original client physically closed before report delivery.
    pub physical_closed: bool,
    /// Incomplete original output retired without claiming whole completion.
    pub output_retired: bool,
    /// Original debts not actually retired; prohibit clean service shutdown.
    pub undrained: usize,
}
/// Bounded service totals, not an interoperability or crypto certificate.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Actually admitted physical clients.
    pub accepted: u64,
    /// Actually physically closed clients.
    pub closed: u64,
    /// Original complete780/781 operations admitted.
    pub requests: u64,
    /// Original whole local782/783 writes.
    pub results_written: u64,
    /// Original clients with an actual failure.
    pub failed: u64,
    /// Original cleanup debts, never guessed zero.
    pub undrained: usize,
}
/// Real native SERVICE observation; original private frames never implement Debug.
#[derive(Debug)]
pub enum Event {
    /// Original accepted socket diagnostic.
    Socket(SocketEvent),
    /// Real access-policy refusal.
    Rejected(PeerAddress),
    /// Original non-recycled local client number.
    Accepted(u64),
    /// Original native stream admission failed and was retired.
    AdmissionFailed(Error),
    /// Actual original client terminal report, preallocated before its IO.
    Closed {
        /// Original service-local client number.
        client: u64,
        /// Original preserved source/native/math/output facts.
        report: Box<ClientReport>,
    },
}
/// One bounded caller-polled SERVICE step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Real finite native/math/retirement activity.
    Activity,
    /// Only the caller's native observation wait ended.
    WaitDeadline,
    /// Admission stopped and all original physical/native owners retired.
    Stopped,
}
