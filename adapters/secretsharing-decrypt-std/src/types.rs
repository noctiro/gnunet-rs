use gnunet_client_host::EndpointSource;
use gnunet_consensus_client_host as consensus;
pub use gnunet_consensus_client_host::Limits as ConsensusLimits;
use gnunet_eddsa::{EddsaPrivateKey, EddsaPublicKey};
use gnunet_secretsharing as math;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    Frame, MAX_MESSAGE_SIZE, OwnedFrame, consensus as consensus_ipc,
    secretsharing::{self as ipc, IndexOrder},
};
use std::{fmt, sync::Arc};
use zeroize::Zeroizing;
/// Original classified refusal/source failure, retaining actual error objects.
#[derive(Debug)]
pub enum Error {
    /// Actual pure resource/time/protocol refusal.
    Protocol(Fault),
    /// Original shared configuration/clock/resolver failure.
    Client(gnunet_client_host::ConnectError),
    /// Actual original CONSENSUS owner failure.
    Consensus(consensus::Error),
    /// Actual original threshold/group/proof failure.
    Math(math::Error),
}
impl From<gnunet_service_runtime::clock::BoundsError> for Error {
    fn from(error: gnunet_service_runtime::clock::BoundsError) -> Self {
        use gnunet_service_runtime::clock::BoundsError;
        match error {
            BoundsError::Deadline => Fault::Deadline.into(),
            BoundsError::Overflow => Fault::Overflow.into(),
            error @ BoundsError::Clock(_) => gnunet_client_host::ConnectError::from(error).into(),
        }
    }
}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<gnunet_client_host::ConnectError> for Error {
    fn from(e: gnunet_client_host::ConnectError) -> Self {
        Self::Client(e)
    }
}
impl From<consensus::Error> for Error {
    fn from(e: consensus::Error) -> Self {
        Self::Consensus(e)
    }
}
impl From<math::Error> for Error {
    fn from(e: math::Error) -> Self {
        Self::Math(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
            Self::Consensus(e) => e.fmt(f),
            Self::Math(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => Some(e),
            Self::Client(e) => Some(e),
            Self::Consensus(e) => Some(e),
            Self::Math(e) => Some(e),
        }
    }
}
pub(crate) struct FixedSource {
    pub(crate) endpoint: EndpointSource,
    pub(crate) bytes: usize,
    pub(crate) limits: ConsensusLimits,
}
impl FixedSource {
    fn new(source: &EndpointSource, limits: ConsensusLimits) -> Result<Self, Error> {
        const PROOF_FRAME_SIZE: usize =
            consensus_ipc::IPC_ELEMENT_PREFIX + ipc::DECRYPT_ELEMENT_BYTES;
        if !(PROOF_FRAME_SIZE..=MAX_MESSAGE_SIZE).contains(&limits.frame_bytes)
            || limits.queued_frames < 3
            || limits.local_elements == 0
            || limits.queued_bytes < limits.frame_bytes
        {
            return Err(Fault::InvalidInput.into());
        }
        let endpoint = source.fixed_endpoint()?;
        let bytes = endpoint
            .fixed_endpoint_storage_bytes()?
            .ok_or(Fault::NotReady)?;
        Ok(Self {
            endpoint,
            bytes,
            limits,
        })
    }

    fn for_roster(&self, count: usize) -> Result<Self, Error> {
        if consensus_ipc::join_encoded_len(count)? > self.limits.frame_bytes {
            return Err(Fault::Capacity.into());
        }
        Ok(Self {
            endpoint: self.endpoint.duplicate()?,
            bytes: self.bytes,
            limits: self.limits,
        })
    }
}

/// Configured raw peer identity, request clock and cooperative signing capability.
pub struct Sources {
    identity: EddsaPublicKey,
    clock: Arc<dyn RuntimeClock>,
    mode: Mode,
}
impl Sources {
    /// Use the configured public identity for single-participant shares.
    #[must_use]
    pub fn local(identity: EddsaPublicKey, clock: Arc<dyn RuntimeClock>) -> Self {
        Self {
            identity,
            clock,
            mode: Mode::Local,
        }
    }

    /// Bind the configured signer, fixed CONSENSUS endpoint and its admission
    /// limits. All decryption work uses the endpoint's clock.
    pub fn cooperative(
        signer: EddsaPrivateKey,
        endpoint: EndpointSource,
        limits: ConsensusLimits,
    ) -> Result<Self, Error> {
        Ok(Self {
            identity: signer.public_key(),
            clock: endpoint.clock(),
            mode: Mode::Cooperative {
                source: FixedSource::new(&endpoint, limits)?,
                signer: Arc::new(signer),
            },
        })
    }
}
/// A request bound to the configured local identity and the selected roster's
/// dependencies. It can wait for an operation permit without opening a socket.
pub struct Prepared {
    pub(crate) request: Request,
    pub(crate) clock: Arc<dyn RuntimeClock>,
    pub(crate) identity: [u8; 32],
    pub(crate) mode: Mode,
}

pub(crate) enum Mode {
    Local,
    Cooperative {
        source: FixedSource,
        signer: Arc<EddsaPrivateKey>,
    },
}

impl Sources {
    /// The public key used to identify this participant in the original roster.
    #[must_use]
    pub const fn peer(&self) -> [u8; 32] {
        *self.identity.as_bytes()
    }

    /// Borrow the clock shared by these endpoints and the service.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn RuntimeClock> {
        &self.clock
    }

    /// Dynamic capacity retained by the configured signer and fixed endpoint.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        match &self.mode {
            Mode::Local => Ok(0),
            Mode::Cooperative { source, .. } => (size_of::<EddsaPrivateKey>()
                + 2 * size_of::<usize>())
            .checked_add(source.bytes)
            .ok_or_else(|| Fault::Overflow.into()),
        }
    }

    /// Bind the local row and select the required dependencies before admission.
    pub fn bind(&self, request: Request) -> Result<Prepared, Error> {
        let identity = self.peer();
        if request.share()?.peer(request.local)? != Some(&identity) {
            return Err(Fault::PermissionDenied.into());
        }
        let mode = if request.is_singleton() {
            Mode::Local
        } else {
            let Mode::Cooperative { source, signer } = &self.mode else {
                return Err(Fault::Unsupported.into());
            };
            Mode::Cooperative {
                source: source.for_roster(request.count)?,
                signer: signer.clone(),
            }
        };
        Ok(Prepared {
            request,
            clock: self.clock.clone(),
            identity,
            mode,
        })
    }
}
/// Finite request and arithmetic limits shared by both decryption modes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Original threshold arithmetic work, entropy and participant limits.
    pub math: math::Limits,
    /// Maximum complete original781 frame/capacity.
    pub frame_bytes: usize,
    /// Maximum actual original share peer count.
    pub peers: usize,
    /// Conservative native reservation plus actual owner allocation capacities.
    pub retained_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        let math = math::Limits::default();
        Self {
            math,
            frame_bytes: MAX_MESSAGE_SIZE,
            peers: ipc::MAX_DECRYPT_PARTICIPANTS.min(math.participants),
            retained_bytes: 32 << 20,
        }
    }
}
impl Limits {
    /// Reject impossible arithmetic and frame policies before creating work.
    pub fn validate(self) -> Result<(), Error> {
        self.math.validate()?;
        if !(ipc::SINGLETON_DECRYPT_FRAME_SIZE..=MAX_MESSAGE_SIZE).contains(&self.frame_bytes)
            || self.peers == 0
            || self.peers > self.math.participants
            || self.retained_bytes == 0
        {
            return Err(Fault::InvalidInput.into());
        }
        Ok(())
    }
}
/// Exclusive zeroizing owner of one actual original781 and its private share.
/// Shape admission does not create a qualified roster or validated share.
pub struct Request {
    frame: OwnedFrame,
    pub(crate) order: IndexOrder,
    pub(crate) start: u64,
    pub(crate) deadline: u64,
    pub(crate) count: usize,
    pub(crate) local: usize,
    threshold: u16,
}
impl Request {
    /// Adopt the exact complete private request; no secret/data Clone is used.
    pub fn from_frame(
        bytes: Zeroizing<Vec<u8>>,
        order: IndexOrder,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::from_owned_frame(OwnedFrame::from_zeroizing(bytes), order, limits)
    }

    /// Adopt an IPC receive buffer without copying the serialized share.
    pub fn from_owned_frame(
        frame: OwnedFrame,
        order: IndexOrder,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if frame.retained_bytes() > limits.frame_bytes {
            return Err(Fault::Capacity.into());
        }
        let ipc::Request::Decrypt {
            start,
            deadline,
            share,
            ..
        } = ipc::Request::decode(Frame::decode(frame.bytes())?)?
        else {
            return Err(Fault::InvalidInput.into());
        };
        let count = share.len();
        let local = usize::from(share.my_peer());
        let threshold = share.threshold();
        if count == 0
            || count > limits.peers
            || local >= count
            || threshold == 0
            || usize::from(threshold) > count
            || start >= deadline
        {
            return Err(math::Error::Roster.into());
        }
        Ok(Self {
            frame,
            order,
            start,
            deadline,
            count,
            local,
            threshold,
        })
    }
    /// Only a sole participant has no peers to notify through CONSENSUS.
    #[must_use]
    pub const fn is_singleton(&self) -> bool {
        self.count == 1
    }

    /// Original threshold, checked against the admitted share's participant count.
    #[must_use]
    pub const fn threshold(&self) -> u16 {
        self.threshold
    }

    /// Original absolute GNUnet deadline, before the caller applies its cap.
    #[must_use]
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.frame.retained_bytes()
    }

    pub(crate) fn ciphertext(&self) -> Result<&[u8; ipc::CIPHERTEXT_BYTES], Error> {
        Ok(self.values()?.0)
    }

    pub(crate) fn share(&self) -> Result<ipc::Share<'_>, Error> {
        Ok(self.values()?.1)
    }

    fn values(&self) -> Result<(&[u8; ipc::CIPHERTEXT_BYTES], ipc::Share<'_>), Error> {
        let ipc::Request::Decrypt {
            ciphertext, share, ..
        } = ipc::Request::decode(Frame::decode(self.frame.bytes())?)?
        else {
            return Err(Fault::Malformed.into());
        };
        Ok((ciphertext, share))
    }
}
/// Facts retained from one admitted decryption.
#[derive(Debug)]
pub struct Report {
    /// Actual SHA512 of that original ciphertext, the fixed C Consensus session.
    pub session: [u8; 64],
    /// Original absolute request start.
    pub start: u64,
    /// Original absolute request deadline.
    pub deadline: u64,
    /// Original share participant count and threshold, without a secret clone.
    pub participants: usize,
    /// Original unchanged required threshold.
    pub threshold: usize,
    /// The operation selected the sole-participant local path.
    pub local_threshold_one: bool,
    /// First actual entropy-provider failure, independent of the pure refusal.
    pub entropy_error: Option<getrandom::Error>,
    /// Explicit caller close was requested, not inferred from an error/EOF.
    pub cancelled: bool,
    /// Configured raw peer identity checked against this share's local participant.
    pub identity: [u8; 32],
    /// The local signer produced the purpose-23 contribution.
    pub signed: bool,
    /// Original whole local contribution write receipt, never a peer ACK.
    pub contribution: Option<consensus::Receipt>,
    /// Actual original whole CONCLUDE local write.
    pub conclude_written: bool,
    /// Actual original525 observed after its whole CONCLUDE.
    pub consensus_done: bool,
    /// Original source loss/unfinished write facts.
    pub consensus_loss: Option<consensus::Loss>,
    /// Actual initial native retry error.
    pub consensus_retry: Option<std::io::Error>,
    /// Distinct verified cooperative partials, including the local proof.
    pub verified: usize,
    /// Rejected invalid/duplicate/unrelated partial elements; no negative proof
    /// is synthesized from resource/entropy/source failure.
    pub rejected: u64,
    /// Terminal protocol decision, absent after cancellation or a source error.
    pub conclusion: Option<Conclusion>,
}
impl Report {
    pub(crate) fn new(request: &Request, session: [u8; 64], identity: [u8; 32]) -> Self {
        Self {
            session,
            start: request.start,
            deadline: request.deadline,
            participants: request.count,
            threshold: usize::from(request.threshold()),
            local_threshold_one: request.is_singleton(),
            entropy_error: None,
            cancelled: false,
            identity,
            signed: false,
            contribution: None,
            conclude_written: false,
            consensus_done: false,
            consensus_loss: None,
            consensus_retry: None,
            verified: 0,
            rejected: 0,
            conclusion: None,
        }
    }
}
/// Nonsecret terminal decision retained after the owner releases private data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conclusion {
    /// The local share or cooperative quorum matched the group public key.
    Decrypted,
    /// CONSENSUS concluded with fewer verified participants than required.
    InsufficientQuorum,
}

/// Result of a completed local or cooperative decryption request.
pub enum Outcome {
    /// The plaintext recovered from a verified share or quorum.
    Decrypted(math::Plaintext),
    /// The original CONSENSUS round finished without a verified quorum.
    InsufficientQuorum,
}

impl Outcome {
    /// The decision that can be reported without retaining any plaintext.
    #[must_use]
    pub const fn conclusion(&self) -> Conclusion {
        match self {
            Self::Decrypted(_) => Conclusion::Decrypted,
            Self::InsufficientQuorum => Conclusion::InsufficientQuorum,
        }
    }

    /// Write the official 782 response, zeroing the unused plaintext on failure.
    pub fn encode_response(&self, output: &mut [u8]) -> Result<usize, Fault> {
        let (success, bytes) = match self {
            Self::Decrypted(plaintext) => (1, plaintext.to_bytes()),
            Self::InsufficientQuorum => (0, Zeroizing::new([0; ipc::FIELD_BYTES])),
        };
        ipc::Response::DecryptDone {
            success,
            plaintext: &bytes,
        }
        .encode(output)
    }
}

/// One finite owner step, including the terminal result of a completed request.
pub enum Progress {
    /// Finite real CPU/source scheduling, never wire or business success.
    Activity,
    /// Invalid or duplicate peer contribution was rejected intact.
    Rejected {
        /// Original claimed peer when structurally available.
        peer: Option<[u8; 32]>,
        /// Actual proof/roster refusal.
        reason: math::Error,
    },
    /// Original local Insert was actually whole-written.
    ContributionWritten,
    /// Actual original525 was observed; combination can now begin.
    ConsensusDone,
    /// Terminal decision after source retirement, before the response is written.
    Done(Outcome),
}
