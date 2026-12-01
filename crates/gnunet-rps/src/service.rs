use crate::sampler::{add, bytes, reserve};
use crate::{Group, Peer, Random, Rank, Sampler};
use alloc::vec::Vec;
use core::{fmt, mem::size_of, num::NonZeroU64};
use gnunet_types::Error;
use gnunet_wire::official::rps::{
    ClientRequest, ClientResponse, MAX_PULL_REPLY_PEERS, MAX_VIEW_REPLY_PEERS, PeerMessage,
};

mod effects;
mod expiry;
mod input;
mod peers;
mod resize;
mod round;
mod storage;

use effects::{Backlog, Batch, Growth as EffectGrowth, Slot as EffectSlot};
use peers::{PeerState, PeerTable, Seed, Slot};

/// An external non-movable lifetime brand for one service.
#[derive(Debug, Default)]
pub struct Instance {
    _private: u8,
}
impl Instance {
    /// Create an unused brand. Keep it outside the service owner.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: 0 }
    }
}
macro_rules! id {
    ($name:ident, $doc:literal) => {
        #[doc=$doc]
        #[derive(Clone, Copy)]
        pub struct $name<'i> {
            brand: &'i Instance,
            serial: NonZeroU64,
        }
        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                core::ptr::eq(self.brand, other.brand) && self.serial == other.serial
            }
        }
        impl Eq for $name<'_> {}
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_tuple(stringify!($name))
                    .field(&self.serial)
                    .finish()
            }
        }
    };
}
id!(
    GroupId,
    "Original instance-branded group generation; never a wire hash."
);
id!(Client, "Original local IPC client generation.");

impl GroupId<'_> {
    /// Diagnostic generation for indexing within one service. Check the full
    /// branded handle when resolving a numeric key.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.serial.get()
    }
}

/// Position of a host's observation of original retirement actions.
#[derive(Debug, Default)]
pub struct RetirementCursor<'i> {
    brand: Option<&'i Instance>,
    through: u64,
}

/// Native ownership to revoke before the next I/O, even if close admission waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retirement<'i> {
    /// Retire all channels and the port of this original group.
    Group(GroupId<'i>),
    /// Retire all channels of this original group and peer.
    Peer {
        /// Original group generation.
        group: GroupId<'i>,
        /// Peer identity within the group.
        peer: Peer,
    },
}

/// Once-only original effect token retained until actual completion.
#[derive(Clone, Copy)]
pub struct EffectId<'i> {
    brand: &'i Instance,
    serial: NonZeroU64,
    slot: EffectSlot,
}
impl PartialEq for EffectId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.brand, other.brand)
            && self.serial == other.serial
            && self.slot == other.slot
    }
}
impl Eq for EffectId<'_> {}
impl fmt::Debug for EffectId<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_tuple("EffectId").field(&self.serial).finish()
    }
}

/// Actual protocol sizes and round timing; microseconds use a monotonic clock.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Initial desired Brahms view size.
    pub view_size: usize,
    /// Independent history sampler elements.
    pub sampler_size: usize,
    /// Mean round interval; actual rounds jitter from one half to three halves.
    pub round_interval: u64,
    /// Original discovery probe lifetime, never renewed by partial writes.
    pub probe_timeout: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            view_size: 10,
            sampler_size: 10,
            round_interval: 30_000_000,
            probe_timeout: 30_000_000,
        }
    }
}
/// Explicit independent resource ceilings, not eager allocation sizes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Main plus simultaneously selected subgroup instances.
    pub groups: usize,
    /// Attached native service clients.
    pub clients: usize,
    /// Known/probing peers in each group.
    pub peers_per_group: usize,
    /// Largest requested local view target and local IPC view response.
    pub view: usize,
    /// Largest independent history sampler size.
    pub sampler: usize,
    /// Original queued and admitted effects together.
    pub effects: usize,
    /// Actual retained capacities including original in-flight payloads/staging.
    pub retained_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            groups: 16,
            clients: 64,
            peers_per_group: 4096,
            view: 1024,
            sampler: 1024,
            effects: 8192,
            retained_bytes: 32 * 1024 * 1024,
        }
    }
}
impl Limits {
    /// Validate pure resource/timing settings before host I/O or entropy use.
    pub fn validate(self, config: Config) -> Result<(), Error> {
        if self.groups == 0
            || self.clients == 0
            || self.peers_per_group == 0
            || self.view == 0
            || self.sampler == 0
            || self.effects < self.groups
            || self.retained_bytes == 0
            || self.sampler > Sampler::MAX_SLOTS
            || self.groups > 65_536
            || self.clients > 65_536
            || self.peers_per_group > 1_048_576
            || self.view > MAX_VIEW_REPLY_PEERS
            || self.effects > 1_048_576
            || config.view_size == 0
            || config.view_size > self.view
            || config.sampler_size == 0
            || config.sampler_size > self.sampler
            || config.round_interval < 2
            || config.round_interval == u64::MAX
            || config.probe_timeout == 0
            || config.probe_timeout == u64::MAX
        {
            return Err(Error::InvalidInput);
        }
        config
            .round_interval
            .checked_add(config.round_interval / 2)
            .ok_or(Error::Overflow)?;
        let minimum = add(
            Sampler::minimum_bytes(config.sampler_size)?,
            add(size_of::<State<'_>>(), Backlog::initial_bytes()?)?,
        )?;
        if minimum > self.retained_bytes {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

/// Owned original peer message; encoding borrows this exact immutable payload.
#[derive(Debug)]
pub enum PeerOutput {
    /// Real header-only probe; no application ACK exists.
    CheckLive,
    /// Brahms push carrying the authenticated sender implicitly.
    Push,
    /// Original outstanding request for this group's current view.
    PullRequest,
    /// Snapshot of the actual view at request handling time.
    PullReply {
        /// Public identities only.
        peers: Vec<Peer>,
    },
}
impl PeerOutput {
    /// Borrow the official wire representation without reinterpreting ownership.
    #[must_use]
    pub fn as_wire(&self) -> PeerMessage<'_> {
        match self {
            Self::CheckLive => PeerMessage::CheckLive,
            Self::Push => PeerMessage::Push,
            Self::PullRequest => PeerMessage::PullRequest,
            Self::PullReply { peers } => PeerMessage::PullReply { peers },
        }
    }
}
/// A concrete original external action; success is never a remote semantic ACK.
#[derive(Debug)]
pub enum Action<'i> {
    /// Bind the exact CADET group port.
    OpenPort {
        /// Original group generation.
        group: GroupId<'i>,
        /// Exact public port hash.
        hash: Group,
    },
    /// Close the actual port and its remaining channel ownership.
    ClosePort {
        /// Original group generation.
        group: GroupId<'i>,
        /// Original public hash.
        hash: Group,
    },
    /// Start or reuse an actual CADET channel; local Written is not online.
    Connect {
        /// Original group generation.
        group: GroupId<'i>,
        /// Authenticated destination.
        peer: Peer,
    },
    /// Retire the actual channel, including original outstanding sends.
    ClosePeer {
        /// Original group generation.
        group: GroupId<'i>,
        /// Original peer.
        peer: Peer,
    },
    /// Send exact original bytes on the original channel generation.
    PeerSend {
        /// Original group generation.
        group: GroupId<'i>,
        /// Destination, never supplied by peer payload.
        peer: Peer,
        /// Immutable original message.
        message: PeerOutput,
    },
    /// Emit a view snapshot to one original IPC client.
    ClientView {
        /// Original client generation.
        client: Client<'i>,
        /// Raw official debug ID, normally zero.
        id: [u8; 4],
        /// Snapshot, not a late borrow of the mutable view.
        peers: Vec<Peer>,
    },
    /// Emit newly accepted biased-stream members to one original client.
    ClientStream {
        /// Original client generation.
        client: Client<'i>,
        /// Actual selected-group observations.
        peers: Vec<Peer>,
    },
}
impl Action<'_> {
    /// Borrow an official client reply; no response exists for other actions.
    #[must_use]
    pub fn client_response(&self) -> Option<ClientResponse<'_>> {
        match self {
            Self::ClientView { id, peers, .. } => Some(ClientResponse::View { id: *id, peers }),
            Self::ClientStream { peers, .. } => Some(ClientResponse::Stream { peers }),
            _ => None,
        }
    }
    fn payload_bytes(&self) -> usize {
        match self {
            Self::ClientView { peers, .. }
            | Self::ClientStream { peers, .. }
            | Self::PeerSend {
                message: PeerOutput::PullReply { peers },
                ..
            } => peers.capacity() * size_of::<Peer>(),
            _ => 0,
        }
    }
    fn group(&self) -> Option<GroupId<'_>> {
        match self {
            Self::OpenPort { group, .. }
            | Self::ClosePort { group, .. }
            | Self::Connect { group, .. }
            | Self::ClosePeer { group, .. }
            | Self::PeerSend { group, .. } => Some(*group),
            _ => None,
        }
    }
    fn is_client_output(&self, client: Client<'_>) -> bool {
        matches!(self, Self::ClientView { client: owner, .. } | Self::ClientStream { client: owner, .. } if *owner == client)
    }
}
/// Original effect still owned by the core until a real host terminal event.
#[derive(Debug)]
pub struct Effect<'i> {
    /// Once-only original action token.
    pub id: EffectId<'i>,
    /// Immutable bytes and original destinations for this action.
    pub action: Action<'i>,
    admitted: bool,
}
impl Effect<'_> {
    /// Whether the host has already accepted this exact original action.
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.admitted
    }
}
/// Actual host terminal disposition; no fake ACK or implicit replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// The original action was actually written/locally applied.
    Written,
    /// The original action provably did not enter its external sink.
    Unsent(Error),
    /// Exposure/processing is uncertain; this original is never replayed.
    Lost(Error),
}
/// Original owned terminal work returned to the host for cause retention.
#[derive(Debug)]
pub struct Terminal<'i> {
    /// Exact original action, including immutable snapshot and IDs.
    pub effect: Effect<'i>,
    /// The real completion supplied by the host.
    pub completion: Completion,
}

struct State<'i> {
    id: GroupId<'i>,
    hash: Group,
    config: Config,
    next_round: u64,
    peers: PeerTable,
    view: Vec<Peer>,
    pushes: Vec<Peer>,
    pulls: Vec<Peer>,
    sampler: Sampler,
}
impl State<'_> {
    fn bytes(&self) -> Result<usize, Error> {
        add(
            add(
                add(self.peers.bytes()?, bytes(&self.view)?)?,
                add(bytes(&self.pushes)?, bytes(&self.pulls)?)?,
            )?,
            self.sampler.retained_bytes()?,
        )
    }
}
#[derive(Clone, Copy)]
struct ClientState<'i> {
    id: Client<'i>,
    group: GroupId<'i>,
    stream: bool,
    view: Option<u32>,
}
struct Stage<'i> {
    next: NonZeroU64,
    effects: Batch<'i>,
    views: Vec<(Client<'i>, Option<u32>)>,
    max_effects: usize,
    max_bytes: usize,
    budget: usize,
}
const PROBE_EFFECTS: usize = 3;

impl<'i> Stage<'i> {
    fn reserve_effects(&mut self, count: usize) -> Result<(), Error> {
        self.reserve_effects_with_payload(count, 0)
    }

    fn reserve_effects_with_payload(&mut self, count: usize, payload: usize) -> Result<(), Error> {
        let required = add(self.effects.len(), count)?;
        if required > self.max_effects {
            return Err(Error::Capacity);
        }
        let minimum = add(
            add(self.bytes()?, payload)?,
            self.effects.growth_bytes(count)?,
        )?;
        let mut spare = self.max_bytes.checked_sub(minimum).ok_or(Error::Capacity)?;
        self.effects.reserve_staging(required, required, &mut spare)
    }

    fn push(&mut self, action: Action<'i>) -> Result<NonZeroU64, Error> {
        self.reserve_effects_with_payload(1, action.payload_bytes())?;
        let serial = self.next;
        self.next = serial.checked_add(1).ok_or(Error::Overflow)?;
        self.effects.push(serial, action);
        Ok(serial)
    }
    fn probe(&mut self, group: GroupId<'i>, peer: Peer) -> Result<NonZeroU64, Error> {
        self.reserve_effects(PROBE_EFFECTS)?;
        self.push(Action::Connect { group, peer })?;
        self.push(Action::PeerSend {
            group,
            peer,
            message: PeerOutput::CheckLive,
        })?;
        self.push(Action::PeerSend {
            group,
            peer,
            message: PeerOutput::PullRequest,
        })
    }
    fn copy_peers(&self, peers: &[Peer]) -> Result<Vec<Peer>, Error> {
        self.collect_peers(peers.len(), peers.iter().copied())
    }
    fn collect_peers(
        &self,
        len: usize,
        peers: impl Iterator<Item = Peer>,
    ) -> Result<Vec<Peer>, Error> {
        let minimum = len.checked_mul(size_of::<Peer>()).ok_or(Error::Overflow)?;
        let remaining = self
            .max_bytes
            .checked_sub(add(self.bytes()?, self.effects.growth_bytes(1)?)?)
            .ok_or(Error::Capacity)?;
        if minimum > remaining {
            return Err(Error::Capacity);
        }
        let mut out = Vec::new();
        reserve(&mut out, len)?;
        if bytes(&out)? > remaining {
            return Err(Error::Capacity);
        }
        out.extend(peers);
        Ok(out)
    }
    fn bytes(&self) -> Result<usize, Error> {
        add(self.effects.bytes()?, bytes(&self.views)?)
    }
    fn remaining_bytes(&self) -> Result<usize, Error> {
        self.max_bytes
            .checked_sub(self.bytes()?)
            .ok_or(Error::Capacity)
    }
    fn charge_scratch(&mut self, bytes: usize) -> Result<(), Error> {
        if bytes > self.remaining_bytes()? {
            return Err(Error::Capacity);
        }
        self.max_bytes -= bytes;
        Ok(())
    }
    fn scratch_vec<T>(&mut self, len: usize) -> Result<Vec<T>, Error> {
        if storage::table_bytes::<T>(len)? > self.remaining_bytes()? {
            return Err(Error::Capacity);
        }
        let mut storage = Vec::new();
        reserve(&mut storage, len)?;
        self.charge_scratch(bytes(&storage)?)?;
        Ok(storage)
    }
    fn release_scratch<T>(&mut self, storage: Vec<T>) -> Result<(), Error> {
        let used = bytes(&storage)?;
        drop(storage);
        self.max_bytes += used;
        debug_assert!(self.max_bytes <= self.budget);
        Ok(())
    }
}

/// Actual no_std protocol owner. The host owns transport, clocks and entropy.
pub struct Service<'i> {
    brand: &'i Instance,
    local: Peer,
    main: GroupId<'i>,
    config: Config,
    limits: Limits,
    next: NonZeroU64,
    now: u64,
    closed: bool,
    groups: Vec<State<'i>>,
    clients: Vec<ClientState<'i>>,
    effects: Backlog<'i>,
}
impl<'i> Service<'i> {
    /// Construct the main group and retain its actual OpenPort action.
    pub fn new(
        brand: &'i mut Instance,
        local: Peer,
        main_hash: Group,
        config: Config,
        limits: Limits,
        now: u64,
        random: &mut impl Random,
    ) -> Result<Self, Error> {
        limits.validate(config)?;
        let main = GroupId {
            brand,
            serial: NonZeroU64::MIN,
        };
        let state = Self::new_state(main, main_hash, config, now, random)?;
        let mut groups = Vec::new();
        reserve(&mut groups, 1)?;
        groups.push(state);
        let effects = Backlog::with_open_port(main, main_hash, NonZeroU64::MIN.saturating_add(1))?;
        let service = Self {
            brand,
            local,
            main,
            config,
            limits,
            next: NonZeroU64::MIN.saturating_add(2),
            now,
            closed: false,
            groups,
            clients: Vec::new(),
            effects,
        };
        service.budget(0)?;
        Ok(service)
    }
    fn new_state(
        id: GroupId<'i>,
        hash: Group,
        config: Config,
        now: u64,
        random: &mut impl Random,
    ) -> Result<State<'i>, Error> {
        Ok(State {
            id,
            hash,
            config,
            next_round: jitter(now, config.round_interval, random)?,
            peers: PeerTable::default(),
            view: Vec::new(),
            pushes: Vec::new(),
            pulls: Vec::new(),
            sampler: Sampler::new(config.sampler_size, random)?,
        })
    }
    fn guard(&self, now: u64) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else if now < self.now {
            Err(Error::TimeUncertain)
        } else {
            Ok(())
        }
    }
    fn group_index(&self, id: GroupId<'i>) -> Result<usize, Error> {
        if !core::ptr::eq(self.brand, id.brand) {
            return Err(Error::StaleGeneration);
        }
        self.groups
            .iter()
            .position(|group| group.id == id)
            .ok_or(Error::StaleGeneration)
    }
    fn client_index(&self, id: Client<'i>) -> Result<usize, Error> {
        self.clients
            .iter()
            .position(|client| client.id == id)
            .ok_or(Error::StaleGeneration)
    }
    fn stage(&self) -> Stage<'i> {
        let available = self
            .limits
            .retained_bytes
            .saturating_sub(self.retained_bytes().unwrap_or(usize::MAX));
        Stage {
            next: self.next,
            effects: Batch::default(),
            views: Vec::new(),
            max_effects: self.limits.effects - self.effects.len(),
            max_bytes: available,
            budget: available,
        }
    }
    fn candidate_space(
        &self,
        stage: &Stage<'i>,
        bytes_to_add: usize,
        effects_to_add: usize,
    ) -> Result<Option<usize>, Error> {
        let effects = add(stage.effects.len(), effects_to_add)?;
        if effects > stage.max_effects {
            return Ok(None);
        }
        let queue = self.queue_growth_bytes(effects, stage.effects.closings())?;
        let staged_effects = stage.effects.growth_bytes(effects_to_add)?;
        let required = add(
            add(stage.bytes()?, bytes_to_add)?,
            add(queue, staged_effects)?,
        )?;
        Ok(stage.max_bytes.checked_sub(required))
    }
    fn queue_growth_bytes(&self, additional: usize, closes: usize) -> Result<usize, Error> {
        self.effects.growth_for(additional, closes)?.minimum()
    }
    fn budget(&self, extra: usize) -> Result<(), Error> {
        if add(self.retained_bytes()?, extra)? > self.limits.retained_bytes {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }
    /// Whether admission has stopped; original host effects can remain live.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    /// A stopped owner is quiescent only after every real terminal disposition.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.closed && self.groups.is_empty() && self.effects.is_empty()
    }
    /// Queued and admitted original effects that still need terminal ownership.
    #[must_use]
    pub fn pending_effects(&self) -> usize {
        self.effects.len()
    }
    /// Actual retained capacities including in-flight original snapshots.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        let mut total = add(
            add(bytes(&self.groups)?, bytes(&self.clients)?)?,
            self.effects.bytes()?,
        )?;
        for group in &self.groups {
            total = add(total, group.bytes()?)?;
        }
        Ok(total)
    }
    fn prepare(&self, stage: &Stage<'i>, transient: usize) -> Result<EffectGrowth<'i>, Error> {
        let required = add(self.effects.len(), stage.effects.len())?;
        if required > self.limits.effects {
            return Err(Error::Capacity);
        }
        let extra = add(stage.bytes()?, transient)?;
        let growth = self
            .effects
            .growth_for(stage.effects.len(), stage.effects.closings())?;
        let spare = stage
            .budget
            .checked_sub(add(extra, growth.minimum()?)?)
            .ok_or(Error::Capacity)?;
        growth.reserve(self.limits.effects, spare)
    }
    fn prepare_staged(&self, stage: &Stage<'i>) -> Result<EffectGrowth<'i>, Error> {
        self.prepare(stage, stage.budget - stage.max_bytes)
    }
    fn append(&mut self, stage: Stage<'i>, queue: EffectGrowth<'i>) {
        self.next = stage.next;
        for (client, view) in stage.views {
            if let Some(state) = self.clients.iter_mut().find(|state| state.id == client) {
                state.view = view;
            }
        }
        self.effects.append(self.brand, queue, stage.effects);
    }
    /// Stable main generation, independent of its wire hash.
    #[must_use]
    pub const fn main_group(&self) -> GroupId<'i> {
        self.main
    }
    /// Exact hash for a currently live original group generation.
    pub fn group_hash(&self, group: GroupId<'i>) -> Result<Group, Error> {
        Ok(self.groups[self.group_index(group)?].hash)
    }
    /// An original ClosePeer still owns all old channel/input/send retirement.
    /// The host may remove this barrier only after physically retiring those
    /// owners and completing that original ClosePeer effect. Stale groups are
    /// checked separately by group_hash/actual input admission.
    #[must_use]
    pub fn peer_closing(&self, group: GroupId<'i>, peer: Peer) -> bool {
        core::ptr::eq(self.brand, group.brand) && self.effects.closing(group, &peer)
    }
    /// Visit newly published, still-outstanding retirements, including those
    /// waiting behind other actions. Admission and terminal ownership stay with
    /// the original effects. The cursor advances only if every visit succeeds;
    /// a retry after a visitor error can observe some of the same retirements.
    /// The order of visits does not indicate the order of effect admission.
    ///
    /// # Errors
    ///
    /// Returns the first error from `visit`.
    pub fn visit_retirements<E>(
        &self,
        cursor: &mut RetirementCursor<'i>,
        mut visit: impl FnMut(Retirement<'i>) -> Result<(), E>,
    ) -> Result<(), E> {
        let after = if cursor
            .brand
            .is_some_and(|brand| core::ptr::eq(brand, self.brand))
        {
            cursor.through
        } else {
            0
        };
        for retirement in self.effects.retirements_since(after) {
            visit(retirement)?;
        }
        *cursor = RetirementCursor {
            brand: Some(self.brand),
            through: self.effects.last_retirement(),
        };
        Ok(())
    }
    /// Current selected group of an original native client.
    pub fn client_group(&self, client: Client<'i>) -> Result<GroupId<'i>, Error> {
        Ok(self.clients[self.client_index(client)?].group)
    }
    /// Attach one real IPC client without inventing any wire acknowledgement.
    pub fn attach_client(&mut self) -> Result<Client<'i>, Error> {
        self.guard(self.now)?;
        if self.clients.len() >= self.limits.clients {
            return Err(Error::Capacity);
        }
        let next = self.next.checked_add(1).ok_or(Error::Overflow)?;
        self.budget(size_of::<ClientState<'i>>())?;
        let mut replacement = if self.clients.len() == self.clients.capacity() {
            let count = add(self.clients.len(), 1)?;
            self.budget(
                count
                    .checked_mul(size_of::<ClientState<'i>>())
                    .ok_or(Error::Overflow)?,
            )?;
            let mut values = Vec::new();
            reserve(&mut values, count)?;
            self.budget(bytes(&values)?)?;
            Some(values)
        } else {
            None
        };
        let id = Client {
            brand: self.brand,
            serial: self.next,
        };
        if let Some(mut values) = replacement.take() {
            values.append(&mut self.clients);
            self.clients = values;
        }
        self.clients.push(ClientState {
            id,
            group: self.main,
            stream: false,
            view: None,
        });
        self.next = next;
        Ok(id)
    }
    /// Oldest unadmitted original action; admitting it never marks a peer live.
    #[must_use]
    pub fn effect(&self) -> Option<&Effect<'i>> {
        self.effects.first()
    }
    /// Transfer the exact original effect to the actual host sink once.
    pub fn admit_effect(&mut self, id: EffectId<'i>) -> Result<(), Error> {
        self.effects.admit(id)
    }
    /// Retire an unadmitted effect with a provably unsent cause.
    pub fn reject_effect(
        &mut self,
        id: EffectId<'i>,
        reason: Error,
    ) -> Result<Terminal<'i>, Error> {
        let effect = self.effects.reject(id)?;
        Ok(self.finish(effect, Completion::Unsent(reason)))
    }
    /// Apply the actual original terminal disposition, never a peer ACK.
    pub fn complete_effect(
        &mut self,
        id: EffectId<'i>,
        completion: Completion,
    ) -> Result<Terminal<'i>, Error> {
        let effect = self.effects.complete(id)?;
        Ok(self.finish(effect, completion))
    }
    fn finish(&mut self, effect: Effect<'i>, completion: Completion) -> Terminal<'i> {
        if let Action::PeerSend {
            group,
            peer,
            message: PeerOutput::PullRequest,
        } = &effect.action
            && let Ok(group_index) = self.group_index(*group)
        {
            self.groups[group_index]
                .peers
                .finish_pull(peer, effect.id, completion);
        }
        Terminal { effect, completion }
    }
    fn stage_view(
        &self,
        group: GroupId<'i>,
        stage: &mut Stage<'i>,
        copy_view: impl Fn(&Stage<'i>) -> Result<Vec<Peer>, Error>,
    ) -> Result<(), Error> {
        for client in &self.clients {
            if client.group != group {
                continue;
            }
            let Some(updates) = client.view else {
                continue;
            };
            stage.push(Action::ClientView {
                client: client.id,
                id: [0; 4],
                peers: copy_view(stage)?,
            })?;
            if updates > 0 {
                reserve(&mut stage.views, 1)?;
                stage.views.push((
                    client.id,
                    if updates == 1 {
                        None
                    } else {
                        Some(updates - 1)
                    },
                ));
            }
        }
        Ok(())
    }
    fn notify_stream(
        &self,
        group: GroupId<'i>,
        peer: Peer,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        for client in &self.clients {
            if client.group == group && client.stream {
                stage.push(Action::ClientStream {
                    client: client.id,
                    peers: stage.copy_peers(&[peer])?,
                })?;
            }
        }
        Ok(())
    }
    /// Apply one actual IPC request. There is no fictitious per-request wire ACK.
    pub fn client_request(
        &mut self,
        client: Client<'i>,
        request: ClientRequest<'_>,
        now: u64,
        random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        let index = self.client_index(client)?;
        match request {
            ClientRequest::Seed { peers } => {
                if peers.len() > self.limits.peers_per_group {
                    return Err(Error::TooLarge);
                }
                let selected = self.clients[index].group;
                // Each idempotent public seed is separately admitted. An error
                // retains its real accepted prefix; it is not a STORE receipt.
                for peer in peers {
                    self.discover(self.main, *peer, now, random, rank)?;
                    if selected != self.main {
                        self.discover(selected, *peer, now, random, rank)?;
                    }
                }
            }
            ClientRequest::SubStart {
                round_interval,
                group,
                ..
            } => self.select_group(client, group, round_interval.as_micros(), now, random)?,
            ClientRequest::SubStop { group } => {
                let selected = self.clients[index].group;
                if selected == self.main || self.group_hash(selected)? != group {
                    return Err(Error::InvalidInput);
                }
                self.select_group(
                    client,
                    self.group_hash(self.main)?,
                    self.config.round_interval,
                    now,
                    random,
                )?;
            }
            ClientRequest::ViewRequest { updates } => {
                let group = self.group_index(self.clients[index].group)?;
                let mut stage = self.stage();
                stage.push(Action::ClientView {
                    client,
                    id: [0; 4],
                    peers: stage.copy_peers(&self.groups[group].view)?,
                })?;
                let queue = self.prepare(&stage, 0)?;
                self.effects.retain_queued(|action| {
                    !matches!(action, Action::ClientView { client: c, .. } if *c == client)
                });
                self.clients[index].view = if updates == 1 {
                    None
                } else {
                    Some(updates.saturating_sub(1))
                };
                self.append(stage, queue);
            }
            ClientRequest::ViewCancel => {
                self.clients[index].view = None;
                self.effects.cancel_queued(|action| {
                    !matches!(action, Action::ClientView { client: c, .. } if *c == client)
                });
            }
            ClientRequest::StreamRequest => self.clients[index].stream = true,
            ClientRequest::StreamCancel => {
                self.clients[index].stream = false;
                self.effects.cancel_queued(|action| {
                    !matches!(action, Action::ClientStream { client: c, .. } if *c == client)
                });
            }
        }
        self.now = now;
        Ok(())
    }
    fn selected_elsewhere(&self, group: GroupId<'i>, except: Client<'i>) -> bool {
        group == self.main
            || self
                .clients
                .iter()
                .any(|client| client.id != except && client.group == group)
    }
    fn close_group_actions(&self, group: GroupId<'i>, stage: &mut Stage<'i>) -> Result<(), Error> {
        let state = &self.groups[self.group_index(group)?];
        // The port owns all of its actual channels. One aggregate retirement
        // must fit independently of the number of merely known public peers.
        stage.push(Action::ClosePort {
            group,
            hash: state.hash,
        })?;
        Ok(())
    }
    fn select_group(
        &mut self,
        client: Client<'i>,
        hash: Group,
        interval: u64,
        now: u64,
        random: &mut impl Random,
    ) -> Result<(), Error> {
        if interval < 2 || interval == u64::MAX {
            return Err(Error::InvalidInput);
        }
        let client_index = self.client_index(client)?;
        let old = self.clients[client_index].group;
        if self.group_hash(old)? == hash {
            // An existing shared port has one coherent round interval.
            if self.groups[self.group_index(old)?].config.round_interval != interval {
                return Err(Error::Conflict);
            }
            return Ok(());
        }
        let mut stage = self.stage();
        let mut fresh = None;
        let selected = if let Some(group) = self.groups.iter().find(|group| group.hash == hash) {
            if group.config.round_interval != interval {
                return Err(Error::Conflict);
            }
            group.id
        } else {
            let retire_old = !self.selected_elsewhere(old, client);
            if self.groups.len() >= self.limits.groups && !retire_old {
                return Err(Error::Capacity);
            }
            let serial = stage.next;
            stage.next = serial.checked_add(1).ok_or(Error::Overflow)?;
            let id = GroupId {
                brand: self.brand,
                serial,
            };
            let config = Config {
                round_interval: interval,
                ..self.config
            };
            self.budget(Sampler::minimum_bytes(config.sampler_size)?)?;
            let state = Self::new_state(id, hash, config, now, random)?;
            self.budget(state.bytes()?)?;
            stage.push(Action::OpenPort { group: id, hash })?;
            fresh = Some(state);
            id
        };
        let retire_old = !self.selected_elsewhere(old, client);
        if retire_old {
            self.close_group_actions(old, &mut stage)?;
        }
        let transient = fresh.as_ref().map_or(Ok(0), State::bytes)?;
        let queue = self.prepare(&stage, transient)?;
        let queue_bytes = queue.bytes()?;
        let group_transient = add(transient, queue_bytes)?;
        let group_table =
            if fresh.is_some() && !retire_old && self.groups.len() == self.groups.capacity() {
                let count = add(self.groups.len(), 1)?;
                self.budget(add(
                    add(stage.bytes()?, group_transient)?,
                    count
                        .checked_mul(size_of::<State<'i>>())
                        .ok_or(Error::Overflow)?,
                )?)?;
                let mut values = Vec::new();
                reserve(&mut values, count)?;
                self.budget(add(add(stage.bytes()?, group_transient)?, bytes(&values)?)?)?;
                Some(values)
            } else {
                None
            };
        // Original admitted writes retain their old client/group identity.
        self.effects.retain_queued(|action| {
            !(action.is_client_output(client) || (retire_old && action.group() == Some(old)))
        });
        if retire_old {
            self.groups.retain(|group| group.id != old);
        }
        if let Some(mut values) = group_table {
            values.append(&mut self.groups);
            self.groups = values;
        }
        if let Some(group) = fresh {
            self.groups.push(group);
        }
        self.clients[client_index].group = selected;
        self.append(stage, queue);
        self.now = now;
        Ok(())
    }
    /// Retire the real original IPC client and its last-selected subgroup.
    /// Admitted original effects still accept only their own terminal outcome.
    pub fn detach_client(&mut self, client: Client<'i>) -> Result<(), Error> {
        let index = self.client_index(client)?;
        let group = self.clients[index].group;
        let retire = !self.selected_elsewhere(group, client);
        let mut stage = self.stage();
        if retire {
            self.close_group_actions(group, &mut stage)?;
        }
        let queue = self.prepare(&stage, 0)?;
        self.effects.retain_queued(|action| {
            !(action.is_client_output(client) || (retire && action.group() == Some(group)))
        });
        self.clients.remove(index);
        if retire {
            self.groups.retain(|state| state.id != group);
        }
        self.append(stage, queue);
        Ok(())
    }
    /// Stop admission and retain concrete close actions for every real group.
    /// Existing admitted originals still require their real terminal events.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        if self.closed && self.groups.is_empty() {
            return Ok(());
        }
        // Stop admission and suppress ordinary work before calculating closing
        // slots. Preserve original admitted work and an earlier retired group's
        // unadmitted ClosePort, whose actual resource still needs retirement.
        self.closed = true;
        self.clients.clear();
        self.effects
            .cancel_queued(|action| matches!(action, Action::ClosePort { .. }));
        let mut stage = self.stage();
        for state in &self.groups {
            self.close_group_actions(state.id, &mut stage)?;
        }
        let queue = self.prepare(&stage, 0)?;
        self.groups.clear();
        self.append(stage, queue);
        self.closed = true;
        Ok(())
    }
}

fn jitter(now: u64, interval: u64, random: &mut impl Random) -> Result<u64, Error> {
    let extra = crate::sampler::uniform_u64(random, interval)?;
    now.checked_add(interval / 2)
        .and_then(|n| n.checked_add(extra))
        .ok_or(Error::Overflow)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test assertions report failed protocol invariants"
)]
mod tests {
    use super::*;
    mod deadlines;
    mod effect_backlog;
    mod round_transactions;

    struct Entropy(u8);
    impl Random for Entropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
            for byte in out {
                self.0 = self.0.wrapping_add(1);
                *byte = self.0;
            }
            Ok(())
        }
    }
    struct TestRank(bool);
    impl Rank for TestRank {
        fn rank(&mut self, key: &[u8; 64], peer: &Peer) -> Result<[u8; 64], Error> {
            if self.0 {
                return Err(Error::Io);
            }
            let mut out = *key;
            out[..32].copy_from_slice(peer);
            Ok(out)
        }
    }
    fn written(service: &mut Service<'_>) -> Result<(), Error> {
        while let Some(effect) = service.effect() {
            let id = effect.id;
            service.admit_effect(id)?;
            let terminal = service.complete_effect(id, Completion::Written)?;
            assert_eq!(terminal.completion, Completion::Written);
        }
        Ok(())
    }
    #[test]
    fn local_written_is_not_remote_live_and_unsolicited_reply_is_rejected() -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(0);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            Limits::default(),
            0,
            &mut random,
        )?;
        written(&mut service)?;
        let group = service.main_group();
        service.discover(group, [3; 32], 0, &mut random, &mut rank)?;
        assert_eq!(
            service.peer_message(
                group,
                [3; 32],
                PeerMessage::PullReply { peers: &[] },
                0,
                &mut random,
                &mut rank
            ),
            Err(Error::Replay)
        );
        written(&mut service)?;
        assert!(service.groups[0].view.is_empty());
        assert!(
            !service.groups[0]
                .peers
                .get(&[3; 32])
                .ok_or(Error::NotFound)?
                .is_online()
        );
        service.peer_message(
            group,
            [3; 32],
            PeerMessage::PullReply { peers: &[] },
            1,
            &mut random,
            &mut rank,
        )?;
        assert_eq!(service.groups[0].view, alloc::vec![[3; 32]]);
        assert_eq!(
            service.peer_message(
                group,
                [3; 32],
                PeerMessage::PullReply { peers: &[] },
                1,
                &mut random,
                &mut rank
            ),
            Err(Error::Replay)
        );
        Ok(())
    }
    #[test]
    fn pull_reply_larger_than_view_is_consumed_with_a_bounded_candidate_table() -> Result<(), Error>
    {
        let mut brand = Instance::new();
        let mut random = Entropy(0);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config {
                view_size: 1,
                ..Config::default()
            },
            Limits {
                view: 1,
                peers_per_group: 2,
                ..Limits::default()
            },
            0,
            &mut random,
        )?;
        written(&mut service)?;
        let group = service.main_group();
        let sender = [3; 32];
        service.discover(group, sender, 0, &mut random, &mut rank)?;
        written(&mut service)?;
        let reply = PeerMessage::PullReply {
            peers: &[[4; 32], [5; 32], [6; 32]],
        };
        service.peer_message(group, sender, reply, 1, &mut random, &mut rank)?;
        assert_eq!(service.groups[0].view, [sender]);
        assert_eq!(service.groups[0].peers.len(), 2);
        assert!(service.groups[0].peers.get(&[4; 32]).is_some());
        assert_eq!(service.pending_effects(), 3);
        assert_eq!(
            service.peer_message(group, sender, reply, 1, &mut random, &mut rank),
            Err(Error::Replay)
        );
        Ok(())
    }
    #[test]
    fn subgroup_recreation_rejects_old_group_and_original_effects_still_retire() -> Result<(), Error>
    {
        let mut brand = Instance::new();
        let mut random = Entropy(3);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            Limits::default(),
            0,
            &mut random,
        )?;
        let client = service.attach_client()?;
        let start = ClientRequest::SubStart {
            reserved: [0; 4],
            round_interval: gnunet_wire::official::RelativeTime::from_micros(30_000_000),
            group: [4; 64],
        };
        service.client_request(client, start, 0, &mut random, &mut rank)?;
        let old = service.client_group(client)?;
        let old_open = service
            .effects
            .iter()
            .find(|effect| matches!(effect.action,Action::OpenPort { group,.. } if group == old))
            .map(|effect| effect.id)
            .ok_or(Error::NotFound)?;
        service.admit_effect(old_open)?;
        service.client_request(
            client,
            ClientRequest::SubStop { group: [4; 64] },
            0,
            &mut random,
            &mut rank,
        )?;
        service.client_request(client, start, 0, &mut random, &mut rank)?;
        let current = service.client_group(client)?;
        assert_ne!(old, current);
        assert_eq!(
            service.peer_connected(old, [3; 32], 0, &mut random, &mut rank),
            Err(Error::StaleGeneration)
        );
        let terminal = service.complete_effect(old_open, Completion::Lost(Error::Io))?;
        assert_eq!(terminal.effect.id, old_open);
        assert_eq!(terminal.completion, Completion::Lost(Error::Io));
        assert!(service.group_hash(current).is_ok());
        Ok(())
    }
    #[test]
    fn rank_failure_does_not_commit_online_view_sampler_or_notifications() -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(9);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            Limits::default(),
            0,
            &mut random,
        )?;
        let group = service.main_group();
        service.discover(group, [3; 32], 0, &mut random, &mut rank)?;
        let pending = service.pending_effects();
        rank.0 = true;
        assert_eq!(
            service.peer_message(
                group,
                [3; 32],
                PeerMessage::CheckLive,
                0,
                &mut random,
                &mut rank
            ),
            Err(Error::Io)
        );
        assert!(
            !service.groups[0]
                .peers
                .get(&[3; 32])
                .ok_or(Error::NotFound)?
                .is_online()
        );
        assert!(service.groups[0].view.is_empty());
        assert_eq!(service.pending_effects(), pending);
        Ok(())
    }
    #[test]
    fn full_output_queue_leaves_the_original_pull_and_group_available_for_retry()
    -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(0);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            Limits {
                groups: 1,
                effects: 3,
                ..Limits::default()
            },
            0,
            &mut random,
        )?;
        let group = service.main_group();
        let sender = [3; 32];
        written(&mut service)?;
        service.discover(group, sender, 0, &mut random, &mut rank)?;
        written(&mut service)?;
        for _ in 0..2 {
            let client = service.attach_client()?;
            service.client_request(
                client,
                ClientRequest::ViewRequest { updates: 2 },
                0,
                &mut random,
                &mut rank,
            )?;
        }
        let retained = service.retained_bytes()?;
        let reply = PeerMessage::PullReply { peers: &[] };
        assert_eq!(
            service.peer_message(group, sender, reply, 1, &mut random, &mut rank),
            Err(Error::Capacity)
        );
        assert_eq!(service.retained_bytes()?, retained);
        assert_eq!(service.now, 0);
        assert_eq!(service.pending_effects(), 2);
        assert!(service.groups[0].view.is_empty());
        assert!(
            !service.groups[0]
                .peers
                .get(&sender)
                .ok_or(Error::NotFound)?
                .is_online()
        );

        written(&mut service)?;
        service.peer_message(group, sender, reply, 1, &mut random, &mut rank)?;
        assert_eq!(service.groups[0].view, [sender]);
        assert_eq!(service.pending_effects(), 2);
        assert!(service.effects.iter().all(|effect| matches!(&effect.action, Action::ClientView { peers, .. } if peers == &[sender])));
        assert_eq!(
            service.peer_message(group, sender, reply, 1, &mut random, &mut rank),
            Err(Error::Replay)
        );
        Ok(())
    }

    #[test]
    fn reply_after_close_keeps_first_hint_order_and_original_admitted_work() -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(0);
        let mut rank = TestRank(false);
        let local = [1; 32];
        let sender = [3; 32];
        let probing = [4; 32];
        let first = [10; 32];
        let second = [9; 32];
        let mut service = Service::new(
            &mut brand,
            local,
            [2; 64],
            Config::default(),
            Limits::default(),
            0,
            &mut random,
        )?;
        written(&mut service)?;
        let group = service.main_group();
        service.discover(group, sender, 0, &mut random, &mut rank)?;
        let connect = service.effect().ok_or(Error::NotFound)?.id;
        service.admit_effect(connect)?;
        service.complete_effect(connect, Completion::Written)?;
        let check = service.effect().ok_or(Error::NotFound)?.id;
        service.admit_effect(check)?;
        written(&mut service)?;
        service.peer_message(
            group,
            sender,
            PeerMessage::CheckLive,
            1,
            &mut random,
            &mut rank,
        )?;
        assert_eq!(service.groups[0].view, [sender]);
        let client = service.attach_client()?;
        service.client_request(
            client,
            ClientRequest::ViewRequest { updates: 0 },
            1,
            &mut random,
            &mut rank,
        )?;
        written(&mut service)?;
        service.discover(group, probing, 1, &mut random, &mut rank)?;

        service.peer_pull_reply_after_close(
            group,
            sender,
            &[sender, first, local, second, first, probing],
            2,
        )?;
        let state = &service.groups[0];
        assert!(state.view.is_empty());
        assert_eq!(state.peers.len(), 3);
        assert!(state.peers.get(&sender).is_none());
        assert!(state.peers.get(&first).is_some() && state.peers.get(&second).is_some());
        assert!(
            state
                .peers
                .get(&probing)
                .ok_or(Error::NotFound)?
                .pull_discovered
        );
        assert_eq!(
            service
                .effects
                .iter()
                .filter_map(|effect| match effect.action {
                    Action::Connect { peer, .. } => Some(peer),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [probing, first, second]
        );
        assert!(
            matches!(service.effects.iter().next_back().map(|effect| &effect.action), Some(Action::ClientView { peers, .. }) if peers.is_empty())
        );
        assert_eq!(
            service.peer_pull_reply_after_close(group, sender, &[], 2),
            Err(Error::Replay)
        );
        let terminal = service.complete_effect(check, Completion::Lost(Error::Io))?;
        assert!(
            matches!(terminal.effect.action, Action::PeerSend { peer, message: PeerOutput::CheckLive, .. } if peer == sender)
        );
        Ok(())
    }
    #[test]
    fn group_close_uses_one_original_port_action_not_one_per_known_peer() -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(7);
        let mut rank = TestRank(false);
        let limits = Limits {
            groups: 2,
            effects: 2,
            peers_per_group: 64,
            ..Limits::default()
        };
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            limits,
            0,
            &mut random,
        )?;
        let client = service.attach_client()?;
        service.client_request(
            client,
            ClientRequest::SubStart {
                reserved: [0; 4],
                round_interval: gnunet_wire::official::RelativeTime::from_micros(30_000_000),
                group: [4; 64],
            },
            0,
            &mut random,
            &mut rank,
        )?;
        written(&mut service)?;
        for index in 0..service.groups.len() {
            let group = service.groups[index].id;
            for value in 0..64 {
                let mut peer = [0; 32];
                peer[0] = value;
                service.peer_connected(group, peer, 0, &mut random, &mut rank)?;
            }
        }
        service.shutdown()?;
        assert_eq!(service.pending_effects(), 2);
        assert!(
            service
                .effects
                .iter()
                .all(|effect| matches!(effect.action, Action::ClosePort { .. }))
        );
        assert!(!service.is_quiescent());
        written(&mut service)?;
        assert!(service.is_quiescent());
        Ok(())
    }
    #[test]
    fn shutdown_cancels_unadmitted_ordinary_work_before_close_admission() -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(11);
        let mut rank = TestRank(false);
        let limits = Limits {
            groups: 2,
            effects: 2,
            ..Limits::default()
        };
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            limits,
            0,
            &mut random,
        )?;
        let client = service.attach_client()?;
        service.client_request(
            client,
            ClientRequest::SubStart {
                reserved: [0; 4],
                round_interval: gnunet_wire::official::RelativeTime::from_micros(30_000_000),
                group: [4; 64],
            },
            0,
            &mut random,
            &mut rank,
        )?;
        assert_eq!(service.pending_effects(), 2);
        service.shutdown()?;
        assert!(
            service
                .effects
                .iter()
                .all(|effect| matches!(effect.action, Action::ClosePort { .. }))
        );
        assert_eq!(service.pending_effects(), 2);
        written(&mut service)?;
        assert!(service.is_quiescent());
        Ok(())
    }
    #[test]
    fn shutdown_retries_after_original_admitted_terminal_without_false_quiescence()
    -> Result<(), Error> {
        let mut brand = Instance::new();
        let mut random = Entropy(17);
        let limits = Limits {
            groups: 1,
            effects: 1,
            ..Limits::default()
        };
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            limits,
            0,
            &mut random,
        )?;
        let original = service.effect().ok_or(Error::NotFound)?.id;
        service.admit_effect(original)?;
        assert_eq!(service.shutdown(), Err(Error::Capacity));
        assert!(service.is_closed());
        assert!(!service.is_quiescent());
        let terminal = service.complete_effect(original, Completion::Lost(Error::Io))?;
        assert_eq!(terminal.effect.id, original);
        service.shutdown()?;
        assert!(!service.is_quiescent());
        written(&mut service)?;
        assert!(service.is_quiescent());
        Ok(())
    }
    #[test]
    fn original_close_peer_blocks_same_peer_recreation_until_actual_terminal() -> Result<(), Error>
    {
        let mut brand = Instance::new();
        let mut random = Entropy(29);
        let mut rank = TestRank(false);
        let mut service = Service::new(
            &mut brand,
            [1; 32],
            [2; 64],
            Config::default(),
            Limits::default(),
            0,
            &mut random,
        )?;
        written(&mut service)?;
        let group = service.main_group();
        let peer = [3; 32];
        service.discover(group, peer, 0, &mut random, &mut rank)?;
        written(&mut service)?;
        service.round(group, 30_000_000, &mut random, &mut rank)?;
        assert!(service.peer_closing(group, peer));
        assert_eq!(
            service.discover(group, peer, 30_000_000, &mut random, &mut rank),
            Err(Error::WouldBlock)
        );
        assert_eq!(
            service.peer_message(
                group,
                peer,
                PeerMessage::CheckLive,
                30_000_000,
                &mut random,
                &mut rank
            ),
            Err(Error::WouldBlock)
        );
        assert_eq!(
            service.peer_connected(group, peer, 30_000_000, &mut random, &mut rank),
            Err(Error::WouldBlock)
        );
        service.peer_lost(group, peer)?;
        assert!(service.groups[0].peers.get(&peer).is_none());
        written(&mut service)?;
        assert!(!service.peer_closing(group, peer));
        service.discover(group, peer, 30_000_000, &mut random, &mut rank)?;
        assert_eq!(service.groups[0].peers.len(), 1);
        assert!(
            !service.groups[0]
                .peers
                .get(&peer)
                .ok_or(Error::NotFound)?
                .is_online()
        );
        Ok(())
    }
}
