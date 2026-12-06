//! Bounded typed search history. Loading facts does not authenticate results.
use super::{association::Link, codec};
pub use crate::search::observation::Observation;
use crate::{
    durable::store::Store,
    keyword_list::{KeywordLabel, KeywordLimits, OwnedKeywords},
    search,
};
use gnunet_crypto::{EddsaPublicKey, gns::EdkeySecret};
use gnunet_fs::{Keywords, Namespace, Uri, ublock::Kind};
use gnunet_types::AbsoluteTime;
use std::{
    collections::{HashMap, HashSet},
    fmt,
};

/// Strict private history refusal, independent of native storage certainty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelError {
    /// A private record version or type is unsupported.
    Version,
    /// Truncated, trailing, noncanonical boolean or malformed field bytes.
    Format,
    /// An explicit task, URI, observation or representation bound was exceeded.
    Limit,
    /// The original next WAL sequence/index is not contiguous.
    Order,
    /// Search kind or namespace differs from the immutable root query.
    Binding,
    /// A lifecycle or historical-summary transition is not permitted.
    Transition,
    /// The filesystem protocol rejected the original query representation.
    Protocol(gnunet_types::Error),
}
impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FS search task model: {self:?}")
    }
}
impl std::error::Error for ModelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}
impl From<gnunet_types::Error> for ModelError {
    fn from(error: gnunet_types::Error) -> Self {
        Self::Protocol(error)
    }
}
/// Immutable original search inputs and complete numeric policy.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub(super) query: Query,
    /// Search/native/artifact policy. Codec omits deadline and decodes it as zero.
    pub options: search::Options,
    /// Maximum retained authenticated raw observations, separate from WAL limits.
    pub max_observations: usize,
}
#[derive(Clone, Debug)]
pub(super) enum Query {
    Keywords(OwnedKeywords),
    Namespace { key: [u8; 32], identifier: Vec<u8> },
}

impl Query {
    pub(super) fn keyword_limits(options: search::Options) -> KeywordLimits {
        let mut uri = options.block.uri;
        uri.max_input_bytes = uri.max_input_bytes.min(codec::MAX_QUERY_BYTES);
        KeywordLimits::new(
            uri,
            options.block.max_label_bytes,
            codec::MAX_KEYWORD_LIST_BYTES,
        )
    }

    pub(super) fn identifier_limit(options: search::Options) -> usize {
        options
            .block
            .uri
            .max_identifier_bytes
            .min(options.block.max_label_bytes)
            .min(codec::MAX_QUERY_BYTES)
    }

    fn namespace(key: [u8; 32], identifier: &[u8]) -> Result<Uri<'_>, ModelError> {
        Ok(Uri::Namespace(Namespace::new(
            EddsaPublicKey::from_bytes(key),
            identifier,
        )?))
    }
}

impl Manifest {
    pub(super) fn new(
        query: Uri<'_>,
        options: search::Options,
        max_observations: usize,
    ) -> Result<Self, ModelError> {
        let query = match query {
            Uri::Keywords(terms) => Query::Keywords(OwnedKeywords::from_terms(
                terms,
                Query::keyword_limits(options),
            )?),
            Uri::Namespace(namespace) => {
                let raw = namespace.identifier();
                if raw.len() > Query::identifier_limit(options) {
                    return Err(ModelError::Limit);
                }
                Query::Namespace {
                    key: *namespace.key().as_bytes(),
                    identifier: codec::copy(raw)?,
                }
            }
            Uri::Content(_) | Uri::Location(_) => return Err(ModelError::Format),
        };
        let manifest = Self {
            options,
            max_observations,
            query,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Lend the authoritative root query with exact ordered labels and mandatory flags.
    ///
    /// # Errors
    /// Returns a protocol or capacity error if the bounded query view cannot be built.
    pub fn with_query<T>(&self, operation: impl FnOnce(Uri<'_>) -> T) -> Result<T, ModelError> {
        match &self.query {
            Query::Keywords(terms) => {
                let mut keywords = Vec::new();
                terms.fill(&mut keywords)?;
                Ok(operation(Uri::Keywords(Keywords::new(&keywords)?)))
            }
            Query::Namespace { key, identifier } => {
                Ok(operation(Query::namespace(*key, identifier)?))
            }
        }
    }

    /// Borrow the original keyword terms, including duplicates, in their original order.
    pub fn keyword_labels(&self) -> Option<impl Iterator<Item = KeywordLabel<'_>> + Clone> {
        match &self.query {
            Query::Keywords(terms) => Some(terms.iter()),
            Query::Namespace { .. } => None,
        }
    }

    /// Render the optional official bookmark without using it to reconstruct the query.
    ///
    /// # Errors
    /// Returns an encoding or capacity error. Literal keywords with no faithful URI
    /// representation return `Ok(None)`.
    pub fn canonical_uri(&self) -> Result<Option<Vec<u8>>, ModelError> {
        match &self.query {
            Query::Keywords(terms) => Ok(terms.uri_bytes()?),
            Query::Namespace { key, identifier } => {
                let uri = Query::namespace(*key, identifier)?;
                let mut encoded = Vec::new();
                let length = uri.encoded_len()?;
                encoded
                    .try_reserve_exact(length)
                    .map_err(|_| ModelError::Limit)?;
                encoded.resize(length, 0);
                uri.encode(&mut encoded)?;
                Ok(Some(encoded))
            }
        }
    }

    /// Check immutable inputs without constructing runtime queries or opening sockets.
    pub fn validate(&self) -> Result<(), ModelError> {
        let limits = search::ManagedLimits::new(self.options.limits).ok_or(ModelError::Limit)?;
        if self.max_observations == 0
            || self.options.native.frame_bytes < gnunet_wire::official::fs::SEARCH_PREFIX
            || self.options.native.frame_bytes > u16::MAX as usize
            || self.options.native.io_slice_bytes == 0
        {
            return Err(ModelError::Limit);
        }
        u64::try_from(self.max_observations).map_err(|_| ModelError::Limit)?;
        match &self.query {
            Query::Keywords(terms) => {
                terms.validate(Query::keyword_limits(self.options))?;
                drop(
                    search::terms::group(
                        terms.iter().map(|word| (word.label, word.mandatory)),
                        limits.get().queries,
                        |a, b| a == b,
                    )
                    .map_err(|error| match error {
                        gnunet_types::Error::Capacity => ModelError::Limit,
                        other => other.into(),
                    })?,
                );
            }
            Query::Namespace { key, identifier } => {
                if identifier.len() > Query::identifier_limit(self.options)
                    || Query::namespace(*key, identifier)?.encoded_len()?
                        > self
                            .options
                            .block
                            .uri
                            .max_input_bytes
                            .min(codec::MAX_QUERY_BYTES)
                {
                    return Err(ModelError::Limit);
                }
            }
        }
        Ok(())
    }
}
/// Historical lifecycle only. Search has no protocol completion or negative end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// The immutable manifest is durable; no runtime is implied.
    Ready,
    /// An explicit caller owns a run; loading this phase means interrupted work.
    Running,
    /// Fresh search work must stop and original native owners must retire.
    PauseRequested,
    /// The caller recorded a settled pause after native retirement.
    Paused,
    /// Cancellation intent is durable and must not resume fresh search work.
    CancelRequested,
    /// Cancellation settlement was recorded; historical results remain intact.
    Cancelled,
    /// A run failed; original observations remain for explicit recovery.
    Failed,
}
impl Phase {
    pub(super) fn detaches_downloads(self) -> bool {
        matches!(self, Self::CancelRequested | Self::Cancelled)
    }
}
/// Last recorded runtime summary, never current authentication or availability.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Total durable raw observations included in this summary.
    pub observations: usize,
    /// Result records observed by that original runtime, including mandatory pending.
    pub results: usize,
    /// Results whose mandatory terms were satisfied in that original runtime.
    pub visible: usize,
    /// Query owners constructed by that runtime, including update descendants.
    pub queries: usize,
}
/// Small lifecycle records and borrowed original ciphertext observations.
#[derive(Clone, Debug)]
pub enum Event<'a> {
    /// First and sole immutable manifest.
    Manifest(Manifest),
    /// Original native observation after authentication, before aggregate admission.
    Observation(Observation<'a>),
    /// Actual producer's lifecycle and independently recorded historical summary.
    Phase {
        /// Original lifecycle fact, not inferred from search silence.
        phase: Phase,
        /// Original runtime summary. It may lag later durable raw observations.
        counts: Counts,
    },
    /// Attach one exact child journal to a verified result.
    Link(Link),
    /// Release a slot only if it still belongs to this child.
    Unlink { result: [u8; 64], child: [u8; 32] },
}
/// Typed history with observation bodies borrowed later from the original Store.
pub struct State {
    /// Original immutable query and policy.
    pub manifest: Manifest,
    /// Last original durable phase, not evidence of a current runtime.
    pub phase: Phase,
    /// Zero-based original Store record indices; no ciphertext body is duplicated.
    pub observations: Vec<usize>,
    /// Last explicit historical summary, which may lag raw observation count.
    pub counts: Counts,
    pub(super) associations: Associations,
    applied: u64,
    last_observed: Option<AbsoluteTime>,
    kind: Kind,
    namespace: [u8; 32],
}
impl State {
    /// Read and structurally check the exact Store prefix without runtime or network work.
    /// Session replay must independently authenticate every original observation.
    pub fn load(store: &mut Store) -> Result<Self, super::Cause> {
        let first = store.read_record(0)?.ok_or(ModelError::Format)?;
        if first.sequence != 1 {
            return Err(ModelError::Order.into());
        }
        let Event::Manifest(manifest) = codec::decode_event(first.kind, first.bytes)? else {
            return Err(ModelError::Format.into());
        };
        let (kind, namespace) = match &manifest.query {
            Query::Namespace { key, .. } => (Kind::Namespace, *key),
            Query::Keywords(_) => {
                let mut seed = [0; 32];
                seed[0] = 1;
                (Kind::Keyword, EdkeySecret::from_seed(seed).public_key())
            }
        };
        let mut state = Self {
            manifest,
            phase: Phase::Ready,
            observations: Vec::new(),
            counts: Counts::default(),
            associations: Associations::default(),
            applied: 1,
            last_observed: None,
            kind,
            namespace,
        };
        for index in 1..store.record_count() {
            let record = store.read_record(index)?.ok_or(ModelError::Order)?;
            state.apply(record.sequence, index, record.kind, record.bytes)?;
        }
        Ok(state)
    }
    /// Number of exact complete records already applied, including the manifest.
    #[must_use]
    pub const fn applied(&self) -> u64 {
        self.applied
    }
    /// Pure lifecycle, binding, bound and historical-time preflight before append.
    pub fn check(&self, event: &Event<'_>) -> Result<(), ModelError> {
        match event {
            Event::Manifest(_) => return Err(ModelError::Transition),
            Event::Observation(observation) => {
                if self.phase != Phase::Running {
                    return Err(ModelError::Transition);
                }
                if self.observations.len() >= self.manifest.max_observations
                    || observation.query_id >= self.manifest.options.limits.queries
                    || observation.label.len() > self.manifest.options.block.max_label_bytes
                    || observation.wire.len() > self.manifest.options.block.max_wire_bytes
                    || observation.wire.len() > self.manifest.options.protocol.max_block_bytes
                    || observation
                        .wire
                        .len()
                        .checked_add(gnunet_wire::official::fs::CLIENT_PUT_PREFIX)
                        .is_none_or(|bytes| bytes > self.manifest.options.native.frame_bytes)
                {
                    return Err(ModelError::Limit);
                }
                if observation.kind != self.kind || *observation.namespace != self.namespace {
                    return Err(ModelError::Binding);
                }
                if observation.label.contains(&0)
                    || observation.wire.len()
                        < gnunet_fs::ublock::HEADER_BYTES + gnunet_fs::ublock::TAG_BYTES + 2
                    || observation.observed_at.as_micros() == u64::MAX
                    || (!observation.expiration.is_never()
                        && observation.expiration.as_micros() < observation.observed_at.as_micros())
                    || self
                        .last_observed
                        .is_some_and(|last| observation.observed_at < last)
                {
                    return Err(ModelError::Format);
                }
            }
            Event::Phase { phase, counts } => {
                if counts.observations > self.observations.len()
                    || counts.results > self.manifest.options.limits.results
                    || counts.visible > counts.results
                    || counts.results > counts.observations
                    || counts.queries > self.manifest.options.limits.queries
                {
                    return Err(ModelError::Limit);
                }
                match phase {
                    Phase::Ready if self.phase != Phase::Ready || *counts != Counts::default() => {
                        return Err(ModelError::Transition);
                    }
                    Phase::Running
                        if matches!(self.phase, Phase::Cancelled | Phase::CancelRequested) =>
                    {
                        return Err(ModelError::Transition);
                    }
                    Phase::PauseRequested
                        if !matches!(self.phase, Phase::Running | Phase::PauseRequested) =>
                    {
                        return Err(ModelError::Transition);
                    }
                    Phase::Paused if self.phase != Phase::PauseRequested => {
                        return Err(ModelError::Transition);
                    }
                    Phase::CancelRequested if self.phase == Phase::Cancelled => {
                        return Err(ModelError::Transition);
                    }
                    Phase::Cancelled if self.phase != Phase::CancelRequested => {
                        return Err(ModelError::Transition);
                    }
                    Phase::Failed
                        if matches!(
                            self.phase,
                            Phase::Ready | Phase::Cancelled | Phase::CancelRequested
                        ) =>
                    {
                        return Err(ModelError::Transition);
                    }
                    _ => {}
                }
            }
            Event::Link(link) => {
                self.check_link(&link.result, link.retained_bytes())?;
                if self.associations.children.contains(&link.manifest.task_id) {
                    return Err(ModelError::Binding);
                }
            }
            Event::Unlink { result, child } => {
                if self.phase.detaches_downloads()
                    || self
                        .associations
                        .get(result)
                        .map(|link| &link.manifest.task_id)
                        != Some(child)
                {
                    return Err(ModelError::Transition);
                }
            }
        }
        Ok(())
    }
    pub(super) fn check_link(&self, result: &[u8; 64], bytes: usize) -> Result<(), ModelError> {
        let limits = self.manifest.options.limits;
        let links = &self.associations;
        if self.phase.detaches_downloads() || links.by_result.contains_key(result) {
            return Err(ModelError::Transition);
        }
        // A live offer can follow an observation beyond the last settled summary.
        if links.by_result.len() >= limits.results.min(self.observations.len())
            || links
                .bytes
                .checked_add(bytes)
                .is_none_or(|n| n > limits.retained_bytes)
        {
            return Err(ModelError::Limit);
        }
        Ok(())
    }
    /// Preflight and reserve only the affected small index before WAL I/O.
    pub fn prepare(&mut self, event: &Event<'_>) -> Result<(), ModelError> {
        self.check(event)?;
        match event {
            Event::Observation(_) => self
                .observations
                .try_reserve(1)
                .map_err(|_| ModelError::Limit)?,
            Event::Link(_) => self.associations.reserve()?,
            _ => {}
        }
        Ok(())
    }
    /// Apply one exact next original record after full decode/check, without
    /// manufacturing aggregate results or treating stored timestamps as signatures.
    pub fn apply(
        &mut self,
        sequence: u64,
        index: usize,
        kind: u16,
        bytes: &[u8],
    ) -> Result<(), ModelError> {
        if self.applied.checked_add(1) != Some(sequence)
            || u64::try_from(index).ok() != Some(self.applied)
        {
            return Err(ModelError::Order);
        }
        let event = codec::decode_event(kind, bytes)?;
        self.prepare(&event)?;
        self.apply_prepared(sequence, index, event)
    }

    /// Apply the checked local event after the Store has committed it.
    pub(super) fn apply_prepared(
        &mut self,
        sequence: u64,
        index: usize,
        event: Event<'_>,
    ) -> Result<(), ModelError> {
        match event {
            Event::Manifest(_) => return Err(ModelError::Transition),
            Event::Observation(observation) => {
                self.observations.push(index);
                self.last_observed = Some(observation.observed_at);
            }
            Event::Phase { phase, counts } => {
                self.phase = phase;
                self.counts = counts;
                if phase == Phase::CancelRequested {
                    self.associations = Associations::default();
                }
            }
            Event::Link(link) => self.associations.insert(link),
            Event::Unlink { result, .. } => self.associations.remove(&result),
        }
        self.applied = sequence;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Associations {
    by_result: HashMap<[u8; 64], Link>,
    children: HashSet<[u8; 32]>,
    bytes: usize,
}
impl Associations {
    pub(super) fn get(&self, result: &[u8; 64]) -> Option<&Link> {
        self.by_result.get(result)
    }

    fn reserve(&mut self) -> Result<(), ModelError> {
        self.by_result
            .try_reserve(1)
            .map_err(|_| ModelError::Limit)?;
        self.children.try_reserve(1).map_err(|_| ModelError::Limit)
    }

    fn insert(&mut self, link: Link) {
        self.bytes += link.retained_bytes();
        self.children.insert(link.manifest.task_id);
        self.by_result.insert(link.result, link);
    }

    fn remove(&mut self, result: &[u8; 64]) {
        if let Some(link) = self.by_result.remove(result) {
            self.bytes -= link.retained_bytes();
            self.children.remove(&link.manifest.task_id);
        }
    }
}

#[cfg(test)]
mod tests;
