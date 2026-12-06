//! Original peer/work capabilities and finite network resource policies.
use super::super::{Brand, ClientId};
use crate::routing::{Estimate, peer_key};
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameParts, core as core_wire,
    dht::{CoreEnvelope, PUT_FIXED_LEN, RouteOptions},
};

/// An original authenticated underlay source admitted by its native owner.
/// An identity or diagnostic serial cannot reconstruct this token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer<'id> {
    pub(super) brand: Brand<'id>,
    pub(super) serial: u64,
}
impl Peer<'_> {
    /// Local diagnostic serial, without connection authority.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}
/// One accepted original local PUT not yet handed to any native FIFO.
/// It outlives the submitting client connection; it cannot be reconstructed
/// from a key, public identity, diagnostic serial or a replacement source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PutId<'id> {
    pub(super) brand: Brand<'id>,
    pub(super) serial: u64,
}
impl PutId<'_> {
    /// Original diagnostic serial, without admission or replay authority.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}
/// Read-only original unsubmitted PUT metadata. Native owners bind its hard
/// once, using the same anchor captured before local request admission.
#[derive(Clone, Copy, Debug)]
pub struct PutInfo<'id> {
    /// Original accepted intent.
    pub put: PutId<'id>,
    /// Original submitting source, possibly already disconnected.
    pub client: ClientId<'id>,
    /// Original canonical acceptance time, never the latest retry time.
    pub accepted: u64,
    /// Original block expiration, not a newly extended cache lease.
    pub expiration: u64,
    /// Earlier of original retention bound and original expiration.
    pub until: u64,
}
/// One original unsubmitted PUT whose current installed BLOCK validation
/// rejected it. No native submission, successful replication or empty result.
#[derive(Clone, Copy, Debug)]
pub struct PutFailure<'id> {
    /// Original accepted source/intent/time metadata, not recreated authority.
    pub info: PutInfo<'id>,
    /// Actual semantic BLOCK refusal; allocation/provider errors stay errors.
    pub reason: Error,
}
/// Bounded cumulative facts. Submission means actual original native FIFO
/// admission, not writing, remote processing, storage or replication success.
#[derive(Clone, Copy, Debug, Default)]
pub struct PutStats {
    /// Original local PUT intents accepted once.
    pub accepted: u64,
    /// Intents whose first original frame actually entered a native FIFO.
    pub submitted: u64,
    /// Original unsubmitted intents retired at their fixed bound.
    pub expired: u64,
    /// Intents retired after actual current BLOCK validation rejected them.
    pub rejected: u64,
    /// Original unsubmitted intents abandoned by explicit permanent shutdown.
    pub closed: u64,
    /// Current actual original intent count, not completed remote writes.
    pub retained: usize,
    /// Actual retained original payload Vec capacities.
    pub payload_bytes: usize,
}
/// One original outbound frame/signature operation bound to this service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Job<'id> {
    pub(super) brand: Brand<'id>,
    pub(super) serial: u64,
}
impl Job<'_> {
    /// Diagnostic serial, never a substitute for the original job.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}
/// Trusted constructor classification of one original P2P job. This metadata
/// neither authenticates a peer nor reconstructs a Job capability from a number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobKind {
    /// Forwarded lookup request.
    Get,
    /// Forwarded storage request.
    Put,
    /// Locally produced or forwarded response; highest DHT transmission class.
    Result,
}

/// One complete official peer frame borrowed from the original outbound job.
/// GET jobs may share the complete frame. PUT jobs may share an unsigned
/// prefix, and both PUT and RESULT jobs may share the payload independently.
#[derive(Clone, Copy, Debug)]
pub struct PeerFrame<'a> {
    pub(super) prefix: &'a [u8],
    pub(super) payload: &'a [u8],
    pub(super) options: RouteOptions,
}

impl<'a> PeerFrame<'a> {
    /// The total wire length, whether the frame borrows one or two buffers.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.prefix.len() + self.payload.len()
    }

    /// The exact encoded routing options of the original job.
    #[must_use]
    pub const fn options(self) -> RouteOptions {
        self.options
    }

    /// Borrow the original buffers in wire order. The second may be empty.
    #[must_use]
    pub const fn slices(self) -> [&'a [u8]; 2] {
        [self.prefix, self.payload]
    }

    /// Borrow the frame as validated wire parts before native admission.
    pub fn wire(self) -> Result<FrameParts<'a>, Error> {
        FrameParts::new(self.prefix, self.payload)
    }

    /// Materialize exact bytes for callers that require a single allocation.
    pub fn to_vec(self) -> Result<Vec<u8>, Error> {
        let mut bytes = super::super::reserved(self.encoded_len())?;
        bytes.extend_from_slice(self.prefix);
        bytes.extend_from_slice(self.payload);
        Ok(bytes)
    }
}

/// Native handoff, not wire transmission, remote processing or replication ACK.
pub enum Work<'a, 'id> {
    /// Sign the original job using the local PILS identity. Obtain the
    /// purpose-6 bytes with [`NetworkOwner::signing_material`](super::NetworkOwner::signing_material)
    /// once its original carrier and the signer are ready.
    Sign {
        /// Original job.
        job: Job<'id>,
        /// Original destination source.
        peer: Peer<'id>,
        /// Exact complete original P2P frame length, allowing the host to bind
        /// a suitable actual carrier before it admits this signature.
        frame_bytes: usize,
        /// Original finite target; native/canonical gates must precede admission.
        until: u64,
    },
    /// Atomically admit this exact frame to the original underlay FIFO. Calling
    /// `admitted` is allowed only after that native owner retains the full frame.
    Send {
        /// Original job.
        job: Job<'id>,
        /// Original destination source, not a replacement connection.
        peer: Peer<'id>,
        /// Original constructor class, preserved through signing and native
        /// selection without decoding or changing the frame.
        kind: JobKind,
        /// Complete official P2P frame, without a private envelope.
        frame: PeerFrame<'a>,
        /// Original finite target, never refreshed by a repeated peek.
        until: u64,
    },
    /// Stop an already issued original signing operation and report its actual
    /// terminal retirement before releasing this job's tombstone.
    Retire {
        /// Original issued job.
        job: Job<'id>,
        /// Original destination, which may already be disconnected.
        peer: Peer<'id>,
    },
}
/// Result of a genuine original signature callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signed {
    /// Verified signature enabled the same original frame for admission.
    Ready,
    /// Original work was canceled/expired; its actual callback retired the debt.
    Retired,
}
/// Read-only original work metadata for the containing native owner. This is
/// neither a provider admission nor a reconstructed send/retirement receipt.
#[derive(Clone, Copy, Debug)]
pub struct JobInfo<'id> {
    /// Actual original core job capability.
    pub job: Job<'id>,
    /// Actual original peer-source capability.
    pub peer: Peer<'id>,
    /// Original fixed canonical target.
    pub until: u64,
    /// Actual provider admission has been reported for this signing job.
    pub issued: bool,
    /// This original work may only retire, never start a new effect.
    pub retiring: bool,
    /// Original unsubmitted local PUT, if this job belongs to that intent.
    /// After any FIFO admission the intent retires permanently, while already
    /// prepared sibling jobs keep their original native debt independently.
    pub put: Option<PutId<'id>>,
}
/// Maximum complete PUT frame bytes deliverable by the selected underlay.
/// This is a size policy, not source, signing, admission or remote authority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PutFrameLimit(usize);
impl PutFrameLimit {
    /// Wire representability only; the host must still apply the actual
    /// carrying endpoint limit before admission and every native handoff.
    pub const WIRE: Self = Self(u16::MAX as usize);
    /// Default CORE profile: one `DHT_CORE` header inside one strictly smaller
    /// than `REMOTE_REQUEST_LIMIT` remote session message. Default IPC framing
    /// permits this size; smaller configured IPC bounds are applied separately.
    pub const CORE: Self = Self(core_wire::REMOTE_REQUEST_LIMIT - 1 - CoreEnvelope::PREFIX_LEN);
    /// Select a complete underlay PUT-frame bound representable on the wire.
    pub fn new(bytes: usize) -> Result<Self, Error> {
        if !(PUT_FIXED_LEN..=usize::from(u16::MAX)).contains(&bytes) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(bytes))
    }
    /// Derive the actual DHT PUT limit from a native CORE client's individual
    /// IPC-frame bound, not its aggregate queue/source budgets. `CORE_SEND` adds
    /// `SEND_PREFIX`; the single wrapped DHT message adds `CoreEnvelope::PREFIX_LEN`.
    /// The remote session requires that single inner message to be strictly
    /// smaller than `REMOTE_REQUEST_LIMIT` even though its aggregate may equal it.
    pub fn from_core_frame_bytes(frame_bytes: usize) -> Result<Self, Error> {
        if frame_bytes > usize::from(u16::MAX) {
            return Err(Error::InvalidInput);
        }
        let messages = frame_bytes
            .checked_sub(core_wire::SEND_PREFIX)
            .ok_or(Error::TooLarge)?
            .min(core_wire::MAX_SEND_BYTES)
            .min(core_wire::REMOTE_REQUEST_LIMIT - 1);
        let bytes = messages
            .checked_sub(CoreEnvelope::PREFIX_LEN)
            .ok_or(Error::TooLarge)?;
        if bytes < PUT_FIXED_LEN {
            return Err(Error::TooLarge);
        }
        Self::new(bytes)
    }
    /// Maximum complete original PUT frame, without its DHT_CORE/IPC wrappers.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }
}
/// Explicit finite bounded policies; logical query ownership may outlive a retry.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Admitted original peer sources.
    pub peers: usize,
    /// Reverse query routes retained from peers.
    pub routes: usize,
    /// Complete original frames/signing debts, including issued tombstones.
    pub output_frames: usize,
    /// Total wire bytes of those original complete frames, charged per job
    /// even when their payload is stored in a shared allocation.
    pub output_bytes: usize,
    /// Exact maximum individual PUT frame; path fitting never uses `output_bytes`.
    pub put_frame_limit: PutFrameLimit,
    /// Held original P2P GET/PUT monitor fanouts, including ready output.
    pub monitor_fanouts: usize,
    /// Held recipient frames across those fanouts, separate from local results.
    pub monitor_frames: usize,
    /// Held monitor-frame allocation capacity charged per original recipient,
    /// even when recipients share the same allocation.
    pub monitor_bytes: usize,
    /// Original accepted PUT intents waiting for their first native admission.
    pub unrouted_puts: usize,
    /// Payload capacity charged to those intents, independent of the cache.
    pub unrouted_put_bytes: usize,
    /// Fixed retention from original local acceptance, capped by block expiry.
    pub unrouted_put_lifetime_micros: u64,
    /// Retry spacing only while no frame was submitted; new peers wake it early.
    pub unrouted_put_retry_micros: u64,
    /// Per-route extended query bytes.
    pub extended_query_bytes: usize,
    /// Received result-filter byte bound, also used for the builtin group's
    /// bit storage. A builtin group's serialization adds its native nonce.
    pub filter_bytes: usize,
    /// Initial filter byte policy when no serialized peer group is supplied.
    pub initial_filter_bytes: usize,
    /// Exact payload hashes per reverse route when its filter codec or the
    /// candidate type is unavailable. Allocated on demand; total hash storage
    /// is bounded by `routes * opaque_seen_hashes * 64` bytes of elements.
    pub opaque_seen_hashes: usize,
    /// Maximum metadata entries in one carried route path.
    pub path_entries: usize,
    /// Total retained cache signed-path Vec capacities, separate from payload
    /// `service::Limits::cache_bytes` and fixed cache entry metadata.
    pub cache_path_bytes: usize,
    /// Original reverse-route retention from initial admission; repeated GETs
    /// merge filters without extending this time.
    pub route_lifetime_micros: u64,
    /// Fixed lifetime of one outbound operation; no poll or clock revision renews it.
    pub operation_lifetime_micros: u64,
    /// Actual local GET retry period, after the prior attempt's handoff.
    pub retry_micros: u64,
    /// Eligible original sources per XOR bucket.
    pub bucket_size: usize,
    /// Cache validated incoming results as well as ordinary PUT blocks.
    pub cache_results: bool,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            peers: 256,
            routes: 4096,
            output_frames: 256,
            output_bytes: 8 * 1024 * 1024,
            put_frame_limit: PutFrameLimit::CORE,
            monitor_fanouts: 256,
            monitor_frames: 128,
            monitor_bytes: 1024 * 1024,
            unrouted_puts: 1024,
            unrouted_put_bytes: 8 * 1024 * 1024,
            unrouted_put_lifetime_micros: 5 * 60 * 1_000_000,
            unrouted_put_retry_micros: 5_000_000,
            extended_query_bytes: 65535,
            filter_bytes: 32768,
            initial_filter_bytes: 64,
            opaque_seen_hashes: 128,
            path_entries: 512,
            cache_path_bytes: 8 * 1024 * 1024,
            route_lifetime_micros: 5 * 60 * 1_000_000,
            operation_lifetime_micros: 30 * 1_000_000,
            retry_micros: 1_000_000,
            bucket_size: 4,
            cache_results: true,
        }
    }
}
impl Limits {
    pub(super) fn validate(self) -> Result<(), Error> {
        if self.peers == 0
            || self.routes == 0
            || self.output_frames == 0
            || self.output_bytes < 208
            || self.monitor_fanouts == 0
            || self.monitor_frames == 0
            || self.monitor_bytes < 88
            || self.unrouted_puts == 0
            || self.unrouted_puts > 65_535
            || self.unrouted_put_bytes == 0
            || self.unrouted_put_lifetime_micros > 5 * 60 * 1_000_000
            || self.unrouted_put_retry_micros > 5_000_000
            || self.filter_bytes > 65531
            || self.initial_filter_bytes > self.filter_bytes
            || self.opaque_seen_hashes == 0
            || self
                .routes
                .checked_mul(self.opaque_seen_hashes)
                .and_then(|n| n.checked_mul(64))
                .is_none_or(|n| n > isize::MAX as usize)
            || self.bucket_size == 0
            || self.path_entries > u16::MAX as usize
            || [
                self.route_lifetime_micros,
                self.operation_lifetime_micros,
                self.retry_micros,
                self.unrouted_put_lifetime_micros,
                self.unrouted_put_retry_micros,
            ]
            .iter()
            .any(|n| *n == 0 || *n == u64::MAX)
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}
/// Current finite NSE policy. Updating an estimate never recreates a source/job.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Real configured/observed logarithmic network-size estimate.
    pub estimate: Estimate,
}
/// Explicit outcome of one original peer request, not a native send ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Valid GET was processed under the bounded reverse-route and terminal
    /// result policy; a terminal cache reply does not retain a pending route.
    Get,
    /// An absent concrete type's GET retained its original opaque XQUERY/filter
    /// and reverse route, without semantic query validation or cache matches.
    OpaqueGet,
    /// Valid PUT was processed under storage/forwarding policy.
    Put,
    /// A complete P2P PUT with no installed type handler was processed only
    /// for opaque transit. This asserts no payload validity, cache admission,
    /// local query match, native FIFO handoff or remote replication success.
    OpaquePut,
    /// Valid original RESULT was delivered/routed with all bounded transitions admitted.
    Result,
    /// A valid installed-type RESULT had no live pending query. Independent
    /// monitor observation was retained, with no cache or query delivery.
    /// The native host may still consider a HELLO for discovery.
    UnmatchedResult,
    /// An absent concrete type's RESULT was correlated/routed as opaque bytes
    /// with exact duplicate history. No validity, trusted cache or Last verdict.
    OpaqueResult,
    /// An absent-type RESULT had no live pending query. Only independent
    /// monitor observation was retained; this asserts no payload validity,
    /// trusted cache admission or query delivery.
    OpaqueUnmatchedResult,
    /// Genuine expired block was ignored.
    Expired,
}
/// Bounded current state, never physical underlay quiescence or remote durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Original peer-source count.
    pub peers: usize,
    /// Live reverse routes.
    pub routes: usize,
    /// Retained original outbound/signature debts.
    pub jobs: usize,
    /// Complete wire byte charge of the retained jobs, including shared payload
    /// bytes once per job.
    pub bytes: usize,
    /// Actual retained cache path allocation capacities, independently bounded.
    pub cache_path_bytes: usize,
    /// Held original P2P monitor groups, whether unresolved or ready.
    pub monitor_fanouts: usize,
    /// Their held original recipient-frame count.
    pub monitor_frames: usize,
    /// Their per-recipient allocation capacity charge.
    pub monitor_bytes: usize,
    /// Original local PUT intents that have not entered any native FIFO.
    pub unrouted_puts: usize,
    /// Payload allocation capacity charged to those intents.
    pub unrouted_put_bytes: usize,
    /// Already issued signature jobs requiring real terminal callbacks.
    pub issued: usize,
    /// Permanent stop forbids new work.
    pub closed: bool,
}
pub(super) struct RoutingIdentity {
    public: [u8; 32],
    key: [u8; 64],
}

impl RoutingIdentity {
    pub(super) fn new(public: [u8; 32]) -> Self {
        Self {
            key: peer_key(&public),
            public,
        }
    }

    pub(super) const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    pub(super) const fn key(&self) -> &[u8; 64] {
        &self.key
    }
}
