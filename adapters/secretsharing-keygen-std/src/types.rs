use gnunet_client_host::EndpointSource;
use gnunet_consensus_client_host as consensus;
use gnunet_eddsa::{EddsaPrivateKey, EddsaSignature};
use gnunet_secretsharing as math;
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    Frame,
    secretsharing::{self as ipc},
};
use std::{fmt, sync::Arc};
/// Original classified refusal/source failure, retaining actual error objects.
#[derive(Debug)]
pub enum Error {
    /// Actual pure resource/time/protocol refusal.
    Protocol(Fault),
    /// Original shared configuration, clock or resolver failure.
    Client(gnunet_client_host::ConnectError),
    /// Actual original CONSENSUS owner failure.
    Consensus(consensus::Error),
    /// Actual original threshold/group/proof failure.
    Math(math::Error),
    /// Actual original Paillier key-generation failure.
    Paillier(gnunet_paillier::Error),
    /// Actual locally produced commitment failed the same original admission.
    LocalCommitment(Rejection),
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
impl From<gnunet_paillier::Error> for Error {
    fn from(e: gnunet_paillier::Error) -> Self {
        Self::Paillier(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
            Self::Consensus(e) => e.fmt(f),
            Self::Math(e) => e.fmt(f),
            Self::Paillier(e) => e.fmt(f),
            Self::LocalCommitment(e) => e.fmt(f),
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
            Self::Paillier(e) => Some(e),
            Self::LocalCommitment(e) => Some(e),
        }
    }
}
/// The configured raw peer signer and the CONSENSUS endpoint for both rounds.
pub struct Sources {
    pub(crate) signer: Arc<EddsaPrivateKey>,
    pub(crate) consensus: EndpointSource,
}
impl Sources {
    /// Freeze the endpoint once. The signer must come from `[PEER] PRIVATE_KEY`.
    pub fn new(signer: Arc<EddsaPrivateKey>, consensus: EndpointSource) -> Result<Self, Error> {
        Ok(Self {
            signer,
            consensus: consensus.fixed_endpoint()?,
        })
    }
}
/// Original native and arithmetic resource policy; no value changes official wire.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Existing threshold arithmetic policy.
    pub math: math::Limits,
    /// Actual Paillier prime-search/work policy.
    pub paillier: gnunet_paillier::Limits,
    /// Maximum complete original780 request.
    pub frame_bytes: usize,
    /// Maximum normalized original roster including the actual local identity.
    pub peers: usize,
    /// Aggregate owner/source/vector reservation, not a measured process RSS cap.
    pub retained_bytes: usize,
    /// Actual native CONSENSUS source policy.
    pub consensus: consensus::Limits,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            math: math::Limits::default(),
            paillier: gnunet_paillier::Limits::default(),
            frame_bytes: 65535,
            peers: 1024,
            retained_bytes: 32 << 20,
            consensus: consensus::Limits::default(),
        }
    }
}
impl Limits {
    /// Validate finite original policies before source construction or entropy.
    pub fn validate(self) -> Result<(), Error> {
        self.math.validate()?;
        self.paillier.validate()?;
        if !(88..=65535).contains(&self.frame_bytes)
            || self.peers == 0
            || self.peers > self.math.participants
            || self.retained_bytes == 0
            || self.consensus.frame_bytes < 430
            || self.consensus.queued_frames < 3
            || self.consensus.local_elements < 1
            || self.consensus.queued_bytes < self.consensus.frame_bytes
        {
            return Err(Fault::InvalidInput.into());
        }
        Ok(())
    }
}
/// Exclusive original780 intent. Shape does not imply a usable DKG or roster.
pub struct Request {
    pub(crate) bytes: Vec<u8>,
    pub(crate) session: [u8; 64],
    pub(crate) start: u64,
    pub(crate) deadline: u64,
    pub(crate) threshold: usize,
}
impl Request {
    /// Adopt one exact original780 without parsing an alternate protocol.
    pub fn from_frame(bytes: Vec<u8>, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        if bytes.len() > limits.frame_bytes || bytes.capacity() > limits.frame_bytes {
            return Err(Fault::Capacity.into());
        }
        let ipc::Request::Generate(request) = ipc::Request::decode(Frame::decode(&bytes)?)? else {
            return Err(Fault::Unsupported.into());
        };
        if request.start >= request.deadline
            || request.threshold == 0
            || usize::from(request.threshold) > limits.peers
            || request.peers.len() / 32 > limits.peers
        {
            return Err(Fault::InvalidInput.into());
        }
        let (session, start, deadline, threshold) = (
            *request.session,
            request.start,
            request.deadline,
            usize::from(request.threshold),
        );
        Ok(Self {
            bytes,
            session,
            start,
            deadline,
            threshold,
        })
    }
}
/// Exact signature/shape/modulus-checked original participant commitment.
/// This is not proof of Paillier factorization or future reveal/fairness.
pub struct PeerCommitment {
    pub(crate) bytes: [u8; ipc::COMMIT_BYTES],
    pub(crate) key: gnunet_paillier::PublicKey,
}
impl PeerCommitment {
    /// Exact original424 bytes, including the verified signature.
    pub const fn bytes(&self) -> &[u8; ipc::COMMIT_BYTES] {
        &self.bytes
    }
    /// Original admitted odd2047/2048-bit modulus, without a factorization claim.
    pub const fn public_key(&self) -> &gnunet_paillier::PublicKey {
        &self.key
    }
}
/// Stage-only owned material. Secret owners deliberately have no Clone/Debug.
/// Drop erases the actual Polynomial/Paillier private owners. No782 is produced.
pub struct Transcript {
    pub(crate) bounds: consensus::Bounds,
    pub(crate) clock: Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    pub(crate) session: [u8; 64],
    pub(crate) start: u64,
    pub(crate) deadline: u64,
    pub(crate) threshold: usize,
    pub(crate) local: usize,
    pub(crate) roster: Vec<[u8; 32]>,
    pub(crate) commitments: Vec<Option<PeerCommitment>>,
    pub(crate) polynomial: math::Polynomial,
    pub(crate) coefficients: math::Commitments,
    pub(crate) keypair: gnunet_paillier::KeyPair,
}
impl Transcript {
    /// Original whole native/canonical targets, unchanged by stage completion.
    pub const fn bounds(&self) -> consensus::Bounds {
        self.bounds
    }
    /// Same original selected clock; cloning creates no new subscription.
    pub fn clock(&self) -> Arc<dyn gnunet_service_runtime::clock::RuntimeClock> {
        self.clock.clone()
    }
    /// Original normalized/sorted roster; its indices never shrink on rejection.
    pub fn roster(&self) -> &[[u8; 32]] {
        &self.roster
    }
    /// Actual local index in that original roster.
    pub const fn local_index(&self) -> usize {
        self.local
    }
    /// Original requested threshold, not a count of received elements.
    pub const fn threshold(&self) -> usize {
        self.threshold
    }
    /// One actual checked commitment in the unchanged original index space.
    pub fn commitment(&self, index: usize) -> Option<&PeerCommitment> {
        self.commitments.get(index).and_then(Option::as_ref)
    }
    /// Transfer the actual private material once for a later explicitly gated phase.
    pub fn into_parts(self) -> TranscriptParts {
        TranscriptParts {
            bounds: self.bounds,
            clock: self.clock,
            session: self.session,
            start: self.start,
            deadline: self.deadline,
            threshold: self.threshold,
            local: self.local,
            roster: self.roster,
            commitments: self.commitments,
            polynomial: self.polynomial,
            coefficients: self.coefficients,
            keypair: self.keypair,
        }
    }
}
/// Exclusive actual Round1 material transferred by Transcript; still no final share.
pub struct TranscriptParts {
    /// Same original whole native/canonical targets, never renewed per phase.
    pub bounds: consensus::Bounds,
    /// Same actual selected Clock authority; no replacement provider is inferred.
    pub clock: Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    /// Original exact Consensus session.
    pub session: [u8; 64],
    /// Original absolute request start.
    pub start: u64,
    /// Original absolute request deadline.
    pub deadline: u64,
    /// Original threshold.
    pub threshold: usize,
    /// Original local index.
    pub local: usize,
    /// Original sorted normalized peers.
    pub roster: Vec<[u8; 32]>,
    /// Actual checked commitments at original indices.
    pub commitments: Vec<Option<PeerCommitment>>,
    /// Actual original zeroizing polynomial.
    pub polynomial: math::Polynomial,
    /// Actual exponentiated coefficients in original order.
    pub coefficients: math::Commitments,
    /// Actual original ephemeral Paillier public/private material.
    pub keypair: gnunet_paillier::KeyPair,
}
/// A closed first CONSENSUS round and the signing authority for its second round.
/// The two stages cannot pick different local peers.
pub struct CompletedRound1 {
    pub(crate) transcript: Transcript,
    pub(crate) consensus: EndpointSource,
    pub(crate) signer: Arc<EddsaPrivateKey>,
    pub(crate) report: Report,
}
impl CompletedRound1 {
    /// Immutable original membership, deadlines and commitment material.
    #[must_use]
    pub const fn transcript(&self) -> &Transcript {
        &self.transcript
    }
    /// Signing and CONSENSUS observations from the completed first round.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.report
    }
}
/// Stage observations. A signature alone proves neither delivery nor consensus.
#[derive(Default)]
pub struct Report {
    /// Configured raw peer identity bound to this commitment.
    pub identity: Option<[u8; 32]>,
    /// Local purpose-21 signature over the commitment.
    pub signature: Option<EddsaSignature>,
    /// Actual original INSERT whole-write receipt.
    pub contribution: Option<consensus::Receipt>,
    /// Actual original CONCLUDE whole-write.
    pub conclude_written: bool,
    /// Actual525 for the original source and whole CONCLUDE.
    pub consensus_done: bool,
    /// Actual original consensus loss/pending/cursor facts.
    pub consensus_loss: Option<consensus::Loss>,
    /// First actual preattachment retry.
    pub consensus_retry: Option<std::io::Error>,
    /// First actual entropy failure, independent of pure error classification.
    pub entropy_error: Option<getrandom::Error>,
    /// Distinct original peers with a retained complete valid commitment.
    pub verified: usize,
    /// Actual rejected invalid/duplicate/foreign elements.
    pub rejected: u64,
    /// Actual explicit caller cancellation request.
    pub cancelled: bool,
    /// Commitment material transferred after the first CONSENSUS round closed.
    pub completed: bool,
}
impl Report {
    /// Actual owned failure-report buffers retained after source retirement.
    /// Inline facts and shared tokens remain in their containing owner layout.
    pub fn retained_storage_bytes(&self) -> Result<usize, Error> {
        Ok(self
            .consensus_loss
            .as_ref()
            .map_or(Ok(0), consensus::Loss::retained_storage_bytes)?)
    }
}

/// Why an incoming first-round commitment was refused.
#[derive(Debug)]
pub enum Rejection {
    /// Actual shape/unknown element type refusal.
    Shape(Fault),
    /// Original claimed signer is not in the normalized original roster.
    Foreign,
    /// This peer already has a retained complete valid commitment. Later signed
    /// regions do not replace it or revoke that original row.
    Duplicate,
    /// A remote element claims the local identity. Only the original locally
    /// signed INSERT path may establish that peer's own commitment row.
    LocalStatement,
    /// Actual original signature refused verification.
    Signature(Fault),
    /// Actual supplied modulus refused the existing Paillier admission.
    Modulus(gnunet_paillier::Error),
}
impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Round1 commitment refusal: {self:?}")
    }
}
impl std::error::Error for Rejection {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Shape(error) | Self::Signature(error) => Some(error),
            Self::Modulus(error) => Some(error),
            Self::Foreign | Self::Duplicate | Self::LocalStatement => None,
        }
    }
}
/// One bounded actual stage event. Only Complete carries the owned stage result.
#[expect(
    clippy::large_enum_variant,
    reason = "Transfer original actual secret polynomial/key material directly without a new fallible terminal boxing allocation"
)]
pub enum Progress {
    /// Real finite CPU/IO progress, never publication or protocol success.
    Activity,
    /// Actual invalid/foreign/duplicate peer element was rejected.
    Rejected {
        /// Original signer when available from the exact frame.
        peer: Option<[u8; 32]>,
        /// Actual original refusal.
        reason: Rejection,
    },
    /// Actual original whole INSERT written; not a service ACK.
    ContributionWritten,
    /// Actual525 observed; final local retirement still precedes Complete.
    ConsensusDone,
    /// The closed commitment round, ready for the reveal stage.
    Complete(CompletedRound1),
}
