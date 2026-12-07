//! Bounded NAT service business state. Providers supply actual interface,
//! resolver, STUN or mapping observations; intent/worker completion alone does
//! not add an address. Snapshot deltas belong to each original registration;
//! one-shot observations have their own finite fanout budget.
pub use crate::address::Advertised;
use crate::{
    Error,
    address::{AddressPolicy, SocketAddress},
};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use gnunet_wire::official::nat::{self, AddressClass};
mod notifications;
use notifications::{Inbox, OneShot, OneShots, SnapshotQueue};
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
/// Resource bounds include both committed state and a bounded transactional
/// recomputation workspace. No Internet data silently grows these tables.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum accepted original service connections.
    pub sources: usize,
    /// Maximum Internet bindings in each registration.
    pub bindings_per_source: usize,
    /// Maximum UTF-8 configuration section bytes, excluding final NUL.
    pub section_bytes: usize,
    /// Maximum original provider leases (interfaces/STUN/mappings/resolvers).
    pub providers: usize,
    /// Maximum addresses in one real provider snapshot.
    pub addresses_per_provider: usize,
    /// Maximum effective addresses per registration.
    pub advertised_per_source: usize,
    /// Maximum pending one-shot hint and reversal recipients across all sources.
    pub events: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            sources: 128,
            bindings_per_source: 64,
            section_bytes: 256,
            providers: 256,
            addresses_per_provider: 128,
            advertised_per_source: 512,
            events: 4096,
        }
    }
}
/// An original accepted connection; private fields prevent cross-Core forgery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    instance: u64,
    serial: u64,
}
impl Source {
    /// Process-local serial for diagnostics, never a wire request id.
    pub const fn serial(self) -> u64 {
        self.serial
    }
}

/// Issues original connection identities without allocating registration state.
#[derive(Debug)]
pub struct SourceIds {
    instance: u64,
    next: u64,
}

impl SourceIds {
    /// Create a distinct owner for connection identities.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Overflow`] if the process has exhausted owner identities.
    pub fn new() -> Result<Self, Error> {
        let instance = NEXT_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Overflow)?;
        Ok(Self { instance, next: 1 })
    }

    /// Issue a fresh identity. It is never reused by this owner.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Overflow`] if the owner has exhausted its serials.
    pub fn issue(&mut self) -> Result<Source, Error> {
        Ok(Source {
            instance: self.instance,
            serial: self.serial()?,
        })
    }

    fn serial(&mut self) -> Result<u64, Error> {
        let n = self.next;
        self.next = n.checked_add(1).ok_or(Error::Overflow)?;
        Ok(n)
    }
}

/// One original address-discovery or mapping provider generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provider {
    instance: u64,
    serial: u64,
}
impl Provider {
    /// Process-local original provider generation.
    pub const fn serial(self) -> u64 {
        self.serial
    }
}
/// Registration-specific configuration loaded from the real requested section.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Whether UPnP mapping is enabled for TCP and UDP NAT bindings.
    pub enable_upnp: bool,
    /// Include loopback/link-local addresses for wildcard binds.
    pub return_local_addresses: bool,
    /// HOLE_EXTERNAL=AUTO port, if explicitly configured.
    pub auto_external_port: Option<u16>,
}
/// Borrowed original registration and its resolved configuration policy.
#[derive(Clone, Copy, Debug)]
pub struct RegistrationInput<'a> {
    /// Original notification flags.
    pub flags: u8,
    /// Original Internet protocol number.
    pub protocol: u8,
    /// Original bounded configuration section bytes.
    pub section: &'a [u8],
    /// Original decoded Internet bindings.
    pub bindings: &'a [SocketAddress],
    /// Actual policy resolved for this registration.
    pub options: Options,
}
/// Which external action supplied a provider. Creating a provider is only
/// a lease: its address set remains empty until publish_snapshot succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderKind {
    /// Actual local interface snapshot. Class is supplied per observation.
    Interface,
    /// Literal or actually resolved HOLE_EXTERNAL addresses for this source.
    Manual(Source),
    /// Host external IPv4 observation for NAT-bound clients and AUTO holes.
    ExternalIp,
    /// Passive STUN response, retained until its original sender's lease expires.
    Stun,
    /// Actually installed mapping, restricted to its original registration,
    /// protocol and internal endpoint. The supplied endpoint has its mapped port.
    Mapping {
        /// Original registration source.
        source: Source,
        /// Original TCP6/UDP17 protocol.
        protocol: u8,
        /// Original internal binding being mapped.
        internal: SocketAddress,
    },
}
/// One address/reversal notification on its original service connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    /// Original service source; never retarget to a reconnect.
    pub source: Source,
    /// Actual state change or received reversal observation.
    pub kind: EventKind,
}
/// There is no generic ACK or fabricated provider-success notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// Exact effective advertised-set delta.
    AddressChange {
        /// True only when the address enters the set.
        added: bool,
        /// Address and class of this exact lease.
        value: Advertised,
    },
    /// One ADD_GLOBAL_ADDRESS observation; no lease or later removal is implied.
    GlobalHint {
        /// Observed IPv4 address, advertised as EXTERN | GLOBAL with port zero.
        ip: [u8; 4],
    },
    /// Original helper's unauthenticated, nonzero-port reverse-connect observation.
    Reverse {
        /// Actual remote endpoint extracted from ICMP.
        remote: SocketAddress,
    },
}
struct Registration {
    flags: u8,
    protocol: u8,
    section: String,
    bindings: Vec<SocketAddress>,
    options: Options,
    receives_global_hints: bool,
    advertised: Vec<Advertised>,
    pending: SnapshotQueue,
    inbox: Inbox,
}
struct SourceRow {
    source: Source,
    registration: Option<Registration>,
}
struct ProviderRow {
    provider: Provider,
    kind: ProviderKind,
    addresses: Vec<Advertised>,
    expires: Option<u64>,
}
/// Read-only original registration, including the real committed address set.
#[derive(Clone, Copy, Debug)]
pub struct RegistrationView<'a> {
    /// Original notification flags.
    pub flags: u8,
    /// Original IP protocol.
    pub protocol: u8,
    /// Actual configuration section.
    pub section: &'a str,
    /// Original Internet bindings (Unix bindings cause no Internet discovery).
    pub bindings: &'a [SocketAddress],
    /// Effective loaded registration options.
    pub options: Options,
    /// Last committed effective address set; poll expire before publishing it.
    pub advertised: &'a [Advertised],
}

impl RegistrationView<'_> {
    fn allows_mapping(&self, protocol: u8, endpoint: SocketAddress) -> bool {
        let port = endpoint.port();
        self.protocol == protocol
            && matches!(protocol, 6 | 17)
            && port != 0
            && !endpoint.is_unspecified()
            && self.bindings.iter().any(|&binding| {
                binding.port() == port
                    && binding.same_family(endpoint)
                    && (binding.is_unspecified() || binding.same_ip(endpoint))
                    && !matches!((binding, endpoint),
                        (SocketAddress::V6 { scope: a, .. }, SocketAddress::V6 { scope: b, .. })
                            if a != 0 && a != b)
            })
    }
}

/// Checked plan for the real outgoing helper. It is not a success/ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reversal {
    /// Original requesting service source.
    pub source: Source,
    /// Caller-supplied local IPv4 for the raw source header.
    pub local: [u8; 4],
    /// Original external IPv4 destination.
    pub remote: [u8; 4],
    /// Original advertised local port.
    pub port: u16,
}
struct Plan {
    sets: Vec<(usize, Vec<Advertised>)>,
    batch: u64,
}
enum Override<'a> {
    None,
    Replace {
        provider: Provider,
        addresses: &'a [Advertised],
        expires: Option<u64>,
        withdrawn: &'a [Provider],
    },
    Remove(Provider),
}
/// Pure business owner. Native code must enforce independent finite hard
/// deadlines, accept canonical logical clock adjustments without renewing them,
/// stop original resources on clock failure, and call expire before
/// draining events. This type neither opens sockets nor claims external IO.
pub struct Core {
    ids: SourceIds,
    limits: Limits,
    // Kept in serial order by monotonic admission and stable removal.
    sources: Vec<SourceRow>,
    providers: Vec<ProviderRow>,
    one_shots: OneShots,
    batch: u64,
}
fn reserve<T>(v: &mut Vec<T>, n: usize) -> Result<(), Error> {
    v.try_reserve_exact(n).map_err(|_| Error::Capacity)
}
fn owned<T: Copy>(input: &[T]) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    reserve(&mut v, input.len())?;
    v.extend_from_slice(input);
    Ok(v)
}
impl Core {
    /// Create an independent bounded owner; instance exhaustion fails closed.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        if limits.sources == 0
            || limits.events == 0
            || limits.providers == 0
            || limits.advertised_per_source == 0
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            ids: SourceIds::new()?,
            limits,
            sources: Vec::new(),
            providers: Vec::new(),
            one_shots: OneShots::default(),
            batch: 0,
        })
    }
    fn source_index(&self, s: Source) -> Result<usize, Error> {
        if s.instance != self.ids.instance {
            return Err(Error::StaleGeneration);
        }
        self.sources
            .binary_search_by_key(&s.serial(), |row| row.source.serial())
            .map_err(|_| Error::StaleGeneration)
    }
    fn provider_index(&self, p: Provider) -> Result<usize, Error> {
        if p.instance != self.ids.instance {
            return Err(Error::StaleGeneration);
        }
        self.providers
            .iter()
            .position(|r| r.provider == p)
            .ok_or(Error::StaleGeneration)
    }
    /// Admit only after an actual accepted MQ. No registration/ready is implied.
    pub fn source_attached(&mut self) -> Result<Source, Error> {
        if self.sources.len() >= self.limits.sources {
            return Err(Error::Capacity);
        }
        reserve(&mut self.sources, 1)?;
        let source = self.ids.issue()?;
        self.sources.push(SourceRow {
            source,
            registration: None,
        });
        Ok(source)
    }
    /// Install the original registration exactly once, after the actual section
    /// has been resolved. Caller decodes native sockaddr ABI before this call.
    /// Unix bindings are accepted by IPC but deliberately omitted from Internet
    /// discovery. A zero-address registration remains valid and can receive
    /// explicit reversal observations when requested.
    pub fn register(
        &mut self,
        source: Source,
        input: RegistrationInput<'_>,
        now: u64,
    ) -> Result<(), Error> {
        let RegistrationInput {
            flags,
            protocol,
            section,
            bindings,
            options,
        } = input;
        let i = self.source_index(source)?;
        if self.sources[i].registration.is_some() {
            return Err(Error::Conflict);
        }
        // TRANSPORT uses protocol 0 for its ordinary reversal subscription.
        // Mapping providers select TCP/UDP separately from this metadata.
        if flags & !(nat::ADDRESSES | nat::REVERSAL) != 0
            || bindings.len() > self.limits.bindings_per_source
        {
            return Err(Error::InvalidInput);
        }
        let section = section.split(|&b| b == 0).next().unwrap_or(&[]);
        if section.len() > self.limits.section_bytes {
            return Err(Error::TooLarge);
        }
        let section = core::str::from_utf8(section).map_err(|_| Error::Malformed)?;
        let mut name = String::new();
        name.try_reserve_exact(section.len())
            .map_err(|_| Error::Capacity)?;
        name.push_str(section);
        let mut r = Registration {
            flags,
            protocol,
            section: name,
            bindings: owned(bindings)?,
            options,
            receives_global_hints: flags & nat::ADDRESSES != 0
                && options.enable_upnp
                && matches!(protocol, 6 | 17)
                && bindings.iter().any(|binding| binding.is_private()),
            advertised: Vec::new(),
            pending: SnapshotQueue::default(),
            inbox: Inbox::default(),
        };
        let desired = self.desired(&r, source, now, &Override::None)?;
        if !desired.is_empty() {
            r.pending.reserve(&[], &desired)?;
            self.batch = self.next_batch()?;
            r.pending.commit(self.batch, &[], &desired);
        }
        r.advertised = desired;
        self.sources[i].registration = Some(r);
        Ok(())
    }
    /// Original registration without hidden mutation or a synthetic INIT marker.
    pub fn registration(&self, source: Source) -> Result<Option<RegistrationView<'_>>, Error> {
        let i = self.source_index(source)?;
        Ok(self.sources[i]
            .registration
            .as_ref()
            .map(|r| RegistrationView {
                flags: r.flags,
                protocol: r.protocol,
                section: &r.section,
                bindings: &r.bindings,
                options: r.options,
                advertised: &r.advertised,
            }))
    }
    /// Mint a new original provider lease. Superseded workers must never reuse
    /// this handle for a retry/reconnect; retired results fail generation checks.
    pub fn provider_started(&mut self, kind: ProviderKind) -> Result<Provider, Error> {
        match kind {
            ProviderKind::Manual(source) => {
                let i = self.source_index(source)?;
                if self.sources[i].registration.is_none() {
                    return Err(Error::NotReady);
                }
            }
            ProviderKind::Mapping {
                source,
                protocol,
                internal,
            } => {
                let registration = self.registration(source)?.ok_or(Error::NotReady)?;
                if !registration.allows_mapping(protocol, internal) {
                    return Err(Error::InvalidInput);
                }
            }
            _ => {}
        }
        if self.providers.len() >= self.limits.providers {
            return Err(Error::Capacity);
        }
        reserve(&mut self.providers, 1)?;
        let provider = Provider {
            instance: self.ids.instance,
            serial: self.ids.serial()?,
        };
        self.providers.push(ProviderRow {
            provider,
            kind,
            addresses: Vec::new(),
            expires: None,
        });
        Ok(provider)
    }
    /// Admit a provider and its first actual snapshot together. A rejected
    /// observation does not leave an empty provider occupying a slot.
    pub fn provider_started_with_snapshot(
        &mut self,
        kind: ProviderKind,
        addresses: &[Advertised],
        expires: Option<u64>,
        now: u64,
    ) -> Result<Provider, Error> {
        let provider = self.provider_started(kind)?;
        if let Err(error) = self.publish_snapshot(provider, addresses, expires, now) {
            self.providers.pop(); // The new row is last and has never committed a snapshot.
            return Err(error);
        }
        Ok(provider)
    }
    /// Atomically replace an original provider's actual observed snapshot and
    /// its original finite freshness deadline. A rejected replacement leaves
    /// the committed provider, address sets and pending notifications intact.
    pub fn publish_snapshot(
        &mut self,
        provider: Provider,
        addresses: &[Advertised],
        expires: Option<u64>,
        now: u64,
    ) -> Result<(), Error> {
        self.replace_snapshot(provider, addresses, expires, &[], now)
    }
    /// Commit a complete interface snapshot and any mapping providers whose
    /// original forwarding interfaces have disappeared in one address update.
    /// The original registrations and their other providers stay active.
    pub fn publish_interface_snapshot(
        &mut self,
        interface: Provider,
        addresses: &[Advertised],
        withdrawn: &[Provider],
        now: u64,
    ) -> Result<(), Error> {
        if self.providers[self.provider_index(interface)?].kind != ProviderKind::Interface {
            return Err(Error::InvalidInput);
        }
        for &provider in withdrawn {
            if !matches!(
                self.providers[self.provider_index(provider)?].kind,
                ProviderKind::Mapping { .. }
            ) {
                return Err(Error::InvalidInput);
            }
        }
        self.replace_snapshot(interface, addresses, None, withdrawn, now)
    }
    fn replace_snapshot(
        &mut self,
        provider: Provider,
        addresses: &[Advertised],
        expires: Option<u64>,
        withdrawn: &[Provider],
        now: u64,
    ) -> Result<(), Error> {
        let index = self.provider_index(provider)?;
        if addresses.len() > self.limits.addresses_per_provider {
            return Err(Error::Capacity);
        }
        if expires.is_some_and(|n| n <= now) {
            return Err(Error::Deadline);
        }
        for a in addresses {
            if a.address.is_unspecified() {
                return Err(Error::InvalidInput);
            }
        }
        let addresses = owned(addresses)?;
        let plan = self.plan(
            now,
            Override::Replace {
                provider,
                addresses: &addresses,
                expires,
                withdrawn,
            },
        )?;
        self.providers[index].addresses = addresses;
        self.providers[index].expires = expires;
        if !withdrawn.is_empty() {
            self.providers.retain(|p| !withdrawn.contains(&p.provider));
        }
        self.commit(plan);
        Ok(())
    }
    /// Retire only the original provider after its real host action/resource is
    /// stopped. Its final removals are committed before this handle is forgotten.
    pub fn provider_stopped(&mut self, provider: Provider, now: u64) -> Result<(), Error> {
        let i = self.provider_index(provider)?;
        let plan = self.plan(now, Override::Remove(provider))?;
        self.providers.swap_remove(i);
        self.commit(plan);
        Ok(())
    }
    /// Explicit freshness expiration. Never refreshes an original deadline.
    /// Each registration can always queue its effective removals independently
    /// of outstanding hints, reversals or another registration's snapshot.
    pub fn expire(&mut self, now: u64) -> Result<(), Error> {
        if !self
            .providers
            .iter()
            .any(|p| p.expires.is_some_and(|n| n <= now))
        {
            return Ok(());
        }
        let plan = self.plan(now, Override::None)?;
        for p in &mut self.providers {
            if p.expires.is_some_and(|n| n <= now) {
                p.addresses.clear();
                p.expires = None;
            }
        }
        self.commit(plan);
        Ok(())
    }
    /// Earliest committed provider expiry, for one native timer registration.
    pub fn next_deadline(&self) -> Option<u64> {
        self.providers.iter().filter_map(|p| p.expires).min()
    }
    /// Take the oldest notification across all sources after expiration preflight.
    /// Recipients of a shared notification batch are ordered by source serial.
    pub fn take_event(&mut self) -> Option<Event> {
        let (_, index) = self
            .sources
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                let r = row.registration.as_ref()?;
                let batch = match (
                    r.pending.first_batch(),
                    self.one_shots.first_batch(&r.inbox),
                ) {
                    (Some(snapshot), Some(observation)) => snapshot.min(observation),
                    (snapshot, observation) => snapshot.or(observation)?,
                };
                Some((batch, index))
            })
            .min()?;
        Some(Event {
            source: self.sources[index].source,
            kind: self.take_notification(index)?,
        })
    }
    /// Take the oldest notification for this physical source without consuming
    /// another source's output. Retired and foreign sources have no events.
    pub fn take_event_for(&mut self, source: Source) -> Option<EventKind> {
        let index = self.source_index(source).ok()?;
        self.take_notification(index)
    }
    fn take_notification(&mut self, index: usize) -> Option<EventKind> {
        let r = self.sources[index].registration.as_mut()?;
        let observation = self.one_shots.first_batch(&r.inbox);
        if r.pending
            .first_batch()
            .is_some_and(|batch| observation.is_none_or(|other| batch < other))
        {
            return r.pending.take();
        }
        self.one_shots.take(&mut r.inbox)
    }
    /// Current queued notification metadata count.
    pub fn pending_events(&self) -> usize {
        self.one_shots.len()
            + self
                .sources
                .iter()
                .filter_map(|row| row.registration.as_ref())
                .map(|r| r.pending.len())
                .sum::<usize>()
    }
    /// Send a global IPv4 hint once to each currently registered NAT client.
    /// Repeated observations are distinct. Rejects the whole fanout with
    /// `WouldBlock` if occupied slots prevent it or `Capacity` if the full
    /// recipient set exceeds the limit or storage cannot be allocated.
    pub fn global_hint(&mut self, ip: [u8; 4]) -> Result<(), Error> {
        self.fanout(OneShot::GlobalHint { ip }, |r| r.receives_global_hints)
    }
    /// True if one committed effective endpoint matches, including port/scope/flow. Native clients retain original padding for the exact C bytewise check.
    pub fn test_address(&self, source: Source, address: SocketAddress) -> Result<bool, Error> {
        Ok(self
            .registration(source)?
            .is_some_and(|r| r.advertised.iter().any(|a| a.address == address)))
    }
    /// Validate the actual one-shot reversal request. It returns only helper
    /// inputs, never an invented wire response or a remote-connect success.
    pub fn request_reversal(
        &self,
        source: Source,
        local: SocketAddress,
        remote: SocketAddress,
    ) -> Result<Reversal, Error> {
        self.registration(source)?.ok_or(Error::NotReady)?;
        let (SocketAddress::V4 { ip: local_ip, port }, SocketAddress::V4 { ip: remote_ip, .. }) =
            (local, remote)
        else {
            return Err(Error::Unsupported);
        };
        if port == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Reversal {
            source,
            local: local_ip,
            remote: remote_ip,
            port,
        })
    }
    /// Publish a real original helper's nonzero-port observation to interested
    /// NAT registrations on that local IPv4. This remains unauthenticated data.
    pub fn reversal_observed(
        &mut self,
        provider: Provider,
        local: [u8; 4],
        remote: [u8; 4],
        port: u16,
    ) -> Result<(), Error> {
        let p = &self.providers[self.provider_index(provider)?];
        if p.kind != ProviderKind::Interface {
            return Err(Error::PermissionDenied);
        }
        if !p
            .addresses
            .iter()
            .any(|a| matches!(a.address,SocketAddress::V4{ip,..}if ip==local))
        {
            return Err(Error::StaleGeneration);
        }
        if port == 0 {
            return Ok(());
        }
        self.fanout(OneShot::Reversal { ip: remote, port }, |r| {
            r.flags & nat::REVERSAL != 0
                && (r.bindings.is_empty()
                    || r.bindings
                        .iter()
                        .any(|b| matches!(b,SocketAddress::V4{ip,..}if *ip==[0;4]||*ip==local))
                        && r.bindings
                            .iter()
                            .any(|b| b.is_unspecified() || b.is_private()))
        })
    }
    /// Physical source loss. Only this connection and its scoped providers are
    /// retired; other registrations and global discovery sources remain valid.
    /// Pending events on the dead original MQ are removed, never rehomed.
    pub fn source_stopped(&mut self, source: Source) -> Result<(), Error> {
        let i = self.source_index(source)?;
        if let Some(registration) = self.sources.remove(i).registration {
            self.one_shots.clear(registration.inbox);
        }
        self.providers.retain(|p|!matches!(p.kind,ProviderKind::Manual(s)|ProviderKind::Mapping{source:s,..}if s==source));
        Ok(())
    }
    fn next_batch(&self) -> Result<u64, Error> {
        self.batch.checked_add(1).ok_or(Error::Overflow)
    }
    fn fanout(
        &mut self,
        kind: OneShot,
        receives: impl Fn(&Registration) -> bool,
    ) -> Result<(), Error> {
        let recipients = self
            .sources
            .iter()
            .filter_map(|row| row.registration.as_ref())
            .filter(|r| receives(r))
            .count();
        if recipients == 0 {
            return Ok(());
        }
        let batch = self.next_batch()?;
        self.one_shots.reserve(recipients, self.limits.events)?;
        for r in self
            .sources
            .iter_mut()
            .filter_map(|row| row.registration.as_mut())
        {
            if receives(r) {
                self.one_shots.push(&mut r.inbox, batch, kind);
            }
        }
        self.batch = batch;
        Ok(())
    }
    fn commit(&mut self, plan: Plan) {
        for (index, set) in plan.sets {
            if let Some(r) = self.sources[index].registration.as_mut() {
                r.pending.commit(plan.batch, &r.advertised, &set);
                r.advertised = set;
            }
        }
        self.batch = plan.batch;
    }
    fn plan(&mut self, now: u64, override_: Override<'_>) -> Result<Plan, Error> {
        let mut sets = Vec::new();
        for (index, row) in self.sources.iter().enumerate() {
            let Some(r) = &row.registration else {
                continue;
            };
            let desired = self.desired(r, row.source, now, &override_)?;
            if r.advertised != desired {
                sets.try_reserve(1).map_err(|_| Error::Capacity)?;
                sets.push((index, desired));
            }
        }
        let batch = if sets.is_empty() {
            self.batch
        } else {
            self.next_batch()?
        };
        for (index, desired) in &sets {
            let r = self.sources[*index]
                .registration
                .as_mut()
                .ok_or(Error::NotReady)?;
            r.pending.reserve(&r.advertised, desired)?;
        }
        Ok(Plan { sets, batch })
    }
    fn desired(
        &self,
        r: &Registration,
        source: Source,
        now: u64,
        override_: &Override<'_>,
    ) -> Result<Vec<Advertised>, Error> {
        let mut out = Vec::new();
        if r.flags & nat::ADDRESSES == 0 {
            return Ok(out);
        }
        let policy = AddressPolicy {
            return_local_addresses: r.options.return_local_addresses,
        };
        let nat_v4_binding = r.bindings.iter().any(|binding| {
            matches!(binding, SocketAddress::V4 { .. })
                && (binding.is_unspecified() || binding.is_private())
        });
        for p in &self.providers {
            let (addresses, expires) = match override_ {
                Override::Remove(id) if *id == p.provider => continue,
                Override::Replace { withdrawn, .. } if withdrawn.contains(&p.provider) => continue,
                Override::Replace {
                    provider,
                    addresses,
                    expires,
                    ..
                } if *provider == p.provider => (*addresses, *expires),
                _ => (&p.addresses[..], p.expires),
            };
            if expires.is_some_and(|n| n <= now) {
                continue;
            }
            for &a in addresses {
                match p.kind {
                    ProviderKind::Manual(owner) if owner != source => continue,
                    ProviderKind::Mapping { source: owner, .. } => {
                        // A registration cannot change its bindings or protocol after
                        // admission; this provider already checked the original owner.
                        if owner != source {
                            continue;
                        }
                        self.push(&mut out, a)?;
                        continue;
                    }
                    ProviderKind::Stun | ProviderKind::ExternalIp => {
                        if !matches!(a.address, SocketAddress::V4 { .. }) {
                            continue;
                        }
                        if p.kind == ProviderKind::ExternalIp
                            && let Some(port) = r.options.auto_external_port
                        {
                            self.project_bindings(
                                &mut out,
                                policy,
                                &r.bindings,
                                Advertised {
                                    address: a.address.with_port(port),
                                    class: AddressClass(
                                        AddressClass::GLOBAL.0 | AddressClass::MANUAL.0,
                                    ),
                                },
                            )?;
                        }
                        if nat_v4_binding {
                            let scope =
                                if p.kind == ProviderKind::ExternalIp && a.address.is_private() {
                                    AddressClass::LAN
                                } else {
                                    AddressClass::GLOBAL
                                };
                            self.push(
                                &mut out,
                                Advertised {
                                    address: a.address.with_port(0),
                                    class: AddressClass(AddressClass::EXTERN.0 | scope.0),
                                },
                            )?;
                        }
                    }
                    ProviderKind::Manual(_) | ProviderKind::Interface => {
                        self.project_bindings(&mut out, policy, &r.bindings, a)?;
                    }
                }
            }
        }
        Ok(out)
    }
    fn project_bindings(
        &self,
        out: &mut Vec<Advertised>,
        policy: AddressPolicy,
        bindings: &[SocketAddress],
        observation: Advertised,
    ) -> Result<(), Error> {
        for &binding in bindings {
            if let Some(selected) = policy.select(binding, observation) {
                self.push(out, selected)?;
            }
        }
        Ok(())
    }
    fn push(&self, out: &mut Vec<Advertised>, value: Advertised) -> Result<(), Error> {
        if out.contains(&value) {
            return Ok(());
        }
        if out.len() >= self.limits.advertised_per_source {
            return Err(Error::Capacity);
        }
        reserve(out, 1)?;
        out.push(value);
        Ok(())
    }
}

#[cfg(test)]
mod external_ip;

#[cfg(test)]
mod mapping_scope {
    use super::*;

    #[test]
    fn mapping_provider_requires_an_original_binding_of_the_same_family() -> Result<(), Error> {
        let mut core = Core::new(Limits::default())?;
        let port = 2086;
        let v6 = SocketAddress::V6 {
            ip: [0; 16],
            port,
            scope: 0,
            flow: 0,
        };
        let v4 = SocketAddress::V4 { ip: [0; 4], port };
        let internal = SocketAddress::V4 {
            ip: [192, 168, 1, 10],
            port,
        };
        let v6_source = core.source_attached()?;
        let dual_source = core.source_attached()?;
        for (source, bindings) in [(v6_source, &[v6][..]), (dual_source, &[v6, v4][..])] {
            core.register(
                source,
                RegistrationInput {
                    flags: nat::ADDRESSES,
                    protocol: 6,
                    section: b"scope",
                    bindings,
                    options: Options::default(),
                },
                1,
            )?;
        }

        for (source, protocol, internal) in [
            (v6_source, 6, internal),
            (dual_source, 17, internal),
            (dual_source, 6, internal.with_port(port + 1)),
        ] {
            assert_eq!(
                core.provider_started(ProviderKind::Mapping {
                    source,
                    protocol,
                    internal
                }),
                Err(Error::InvalidInput)
            );
        }
        let provider = core.provider_started(ProviderKind::Mapping {
            source: dual_source,
            protocol: 6,
            internal,
        })?;
        let external = Advertised {
            address: SocketAddress::V4 {
                ip: [192, 0, 2, 1],
                port: 2087,
            },
            class: AddressClass::EXTERN,
        };
        core.publish_snapshot(provider, &[external], None, 1)?;
        assert!(
            core.registration(v6_source)?
                .ok_or(Error::NotReady)?
                .advertised
                .is_empty()
        );
        assert_eq!(
            core.registration(dual_source)?
                .ok_or(Error::NotReady)?
                .advertised,
            &[external]
        );
        Ok(())
    }

    #[test]
    fn mapping_provider_preserves_lan_and_external_scope_in_notifications() -> Result<(), Error> {
        let mut core = Core::new(Limits::default())?;
        let source = core.source_attached()?;
        let internal = SocketAddress::V4 {
            ip: [192, 168, 1, 10],
            port: 2086,
        };
        core.register(
            source,
            RegistrationInput {
                flags: nat::ADDRESSES,
                protocol: 6,
                section: b"scope",
                bindings: &[internal],
                options: Options::default(),
            },
            1,
        )?;
        let provider = core.provider_started(ProviderKind::Mapping {
            source,
            protocol: 6,
            internal,
        })?;
        for (ip, class) in [
            ([100, 64, 1, 2], AddressClass::LAN),
            ([8, 8, 8, 8], AddressClass::EXTERN),
        ] {
            let value = Advertised {
                address: SocketAddress::V4 { ip, port: 2086 },
                class,
            };
            core.publish_snapshot(provider, &[value], None, 2)?;
            assert_eq!(
                core.registration(source)?
                    .ok_or(Error::NotReady)?
                    .advertised,
                &[value]
            );
            let mut added = None;
            while let Some(event) = core.take_event() {
                if let EventKind::AddressChange { added: true, value } = event.kind {
                    added = Some(value);
                }
            }
            assert_eq!(added, Some(value));
        }
        Ok(())
    }
}

#[cfg(test)]
mod clock_model {
    use super::*;

    #[test]
    fn logical_rollback_preserves_expiry_and_cannot_revive_removed_addresses() -> Result<(), Error>
    {
        let mut core = Core::new(Limits::default())?;
        // These are mock source/provider observations for the pure state contract.
        // They perform no native I/O and confer no provider or discovery credit.
        let source = core.source_attached()?;
        core.register(
            source,
            RegistrationInput {
                flags: nat::ADDRESSES,
                protocol: 17,
                section: b"example",
                bindings: &[SocketAddress::V4 {
                    ip: [0; 4],
                    port: 42,
                }],
                options: Options::default(),
            },
            100,
        )?;
        let provider = core.provider_started(ProviderKind::Interface)?;
        core.publish_snapshot(
            provider,
            &[Advertised {
                address: SocketAddress::V4 {
                    ip: [192, 0, 2, 7],
                    port: 0,
                },
                class: AddressClass::LAN,
            }],
            Some(200),
            100,
        )?;
        assert!(matches!(
            core.take_event(),
            Some(Event {
                kind: EventKind::AddressChange { added: true, .. },
                ..
            })
        ));
        core.expire(50)?;
        assert_eq!(core.next_deadline(), Some(200));
        assert_eq!(
            core.registration(source)?
                .ok_or(Error::NotReady)?
                .advertised
                .len(),
            1
        );
        assert!(core.take_event().is_none());
        core.expire(200)?;
        assert!(matches!(
            core.take_event(),
            Some(Event {
                kind: EventKind::AddressChange { added: false, .. },
                ..
            })
        ));
        core.expire(40)?;
        assert!(
            core.registration(source)?
                .ok_or(Error::NotReady)?
                .advertised
                .is_empty()
        );
        assert!(core.next_deadline().is_none());
        assert!(core.take_event().is_none());
        core.provider_stopped(provider, 40)?;
        assert_eq!(
            core.publish_snapshot(provider, &[], Some(300), 40),
            Err(Error::StaleGeneration)
        );
        Ok(())
    }
}
