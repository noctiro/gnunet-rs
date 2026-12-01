//! Caller-owned DV metadata. Source and instance owners outlive their loan.
use gnunet_transport::dv::routes::{CompactStorage, ProbeSlot, SourceSlot};
use gnunet_transport_dv_crypto::{
    cache::{ReceiveSlot, SendSlot},
    replay::{NonceSlot, PeerSlot},
};
use gnunet_transport_dv_runtime_host::{ReceivePlan, Storage};
use gnunet_types::Error;
use std::{fmt, mem::size_of, num::NonZeroUsize};

/// Absolute helper-only reported-capacity ceiling, independent of a caller's
/// lower configured pool budget. Excludes separately bounded Runtime/PILS/IO.
pub const MAX_POOL_BYTES: usize = 64 * 1024 * 1024;
/// Absolute total fixed-slot count bound, independently of struct layout.
pub const MAX_METADATA_ROWS: usize = 350_000;
/// Maximum shared plaintext loan count, unrelated to the number of peers.
pub const MAX_PLAINTEXT_BUFFERS: usize = 64;

/// Bounded metadata allocation and shared BOX receive policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Empty route rows, at most 8192.
    pub routes: usize,
    /// Empty original probe rows, at most 1024.
    pub probes: usize,
    /// Empty source watermark rows, at most 16384.
    pub sources: usize,
    /// Empty reusable sender-material slots, at most 1024.
    pub send_materials: usize,
    /// Empty reusable recipient-material slots, at most 1024.
    pub receive_materials: usize,
    /// Empty live replay peer rows, at most 16384.
    pub replay_peers: usize,
    /// Empty exact live replay nonce rows, at most 262144.
    pub replay_nonces: usize,
    /// Shared BOX receive slots, from 1 to 64.
    pub plaintext_buffers: usize,
    /// Complete BOX frame ceiling.
    pub frame_bytes: usize,
    /// Aggregate metadata and route path capacity, including one path
    /// replacement and inline state. At most 64 MiB.
    pub max_total_bytes: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            routes: 192,
            probes: 8,
            sources: 64,
            send_materials: 16,
            receive_materials: 16,
            replay_peers: 128,
            replay_nonces: 4096,
            plaintext_buffers: 4,
            frame_bytes: usize::from(u16::MAX),
            max_total_bytes: 8 * 1024 * 1024,
        }
    }
}
/// One independently accounted memory class. Reported capacity is actual
/// Vec::capacity()*element_size, not an invented RSS/allocator overhead measure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    /// Initialized logical content requested by the policy.
    pub requested: usize,
    /// Actual Rust-reported element capacity reserved for this class.
    pub reserved: usize,
}
/// Capacity snapshot for pool construction and lending. It excludes allocator
/// bookkeeping, runtime packet queues, PILS and persistent storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Fixed route, cache and replay element arrays.
    pub metadata: Usage,
    /// Allowance for live route buffers and one replacement. No route buffers
    /// are allocated at construction or lending.
    pub route_path_budget_bytes: usize,
    /// Inline Pools struct bytes, including Vec headers/policy/this observation.
    pub inline_bytes: usize,
    /// Planned admission charge before accounting for actual Vec capacities.
    pub requested_bytes: usize,
    /// Allocated capacities at this snapshot plus inline bytes.
    pub reserved_bytes: usize,
    /// Allocated capacities plus the allowance for route paths.
    pub charged_bytes: usize,
    /// Live allocation count at the snapshot.
    pub allocations: usize,
    /// Whether the one original Storage loan has actually been issued.
    pub lent: bool,
}
struct Layout {
    metadata: usize,
    route_paths: usize,
    inline: usize,
    total: usize,
    receive: ReceivePlan,
}
fn add(a: usize, b: usize) -> Result<usize, Error> {
    a.checked_add(b).ok_or(Error::Overflow)
}
fn mul(a: usize, b: usize) -> Result<usize, Error> {
    a.checked_mul(b).ok_or(Error::Overflow)
}
fn bytes<T>(n: usize) -> Result<usize, Error> {
    mul(n, size_of::<T>())
}
fn sum(values: &[usize]) -> Result<usize, Error> {
    values.iter().try_fold(0, |n, v| add(n, *v))
}
impl Policy {
    fn layout(self) -> Result<Layout, Error> {
        let counts = [
            self.routes,
            self.probes,
            self.sources,
            self.send_materials,
            self.receive_materials,
            self.replay_peers,
            self.replay_nonces,
        ];
        if counts.contains(&0)
            || self.routes > 8192
            || self.probes > 1024
            || self.sources > 16384
            || self.send_materials > 1024
            || self.receive_materials > 1024
            || self.replay_peers > 16384
            || self.replay_nonces > 262144
            || self.plaintext_buffers > MAX_PLAINTEXT_BUFFERS
            || self.max_total_bytes == 0
            || self.max_total_bytes > MAX_POOL_BYTES
        {
            return Err(Error::InvalidInput);
        }
        if sum(&counts)? > MAX_METADATA_ROWS {
            return Err(Error::Capacity);
        }
        let routes = CompactStorage::planned_memory(self.routes)?;
        let metadata = sum(&[
            routes.slot_bytes,
            bytes::<ProbeSlot>(self.probes)?,
            bytes::<SourceSlot>(self.sources)?,
            bytes::<SendSlot<'static, 'static>>(self.send_materials)?,
            bytes::<ReceiveSlot<'static, 'static>>(self.receive_materials)?,
            bytes::<PeerSlot<'static>>(self.replay_peers)?,
            bytes::<NonceSlot<'static>>(self.replay_nonces)?,
        ])?;
        let receive = ReceivePlan::new(
            NonZeroUsize::new(self.plaintext_buffers).ok_or(Error::InvalidInput)?,
            self.frame_bytes,
        )?;
        let inline = size_of::<Pools<'static, 'static>>();
        let total = sum(&[metadata, routes.path_budget_bytes, inline])?;
        if total > self.max_total_bytes {
            return Err(Error::Capacity);
        }
        Ok(Layout {
            metadata,
            route_paths: routes.path_budget_bytes,
            inline,
            total,
            receive,
        })
    }
    /// Validate all counts, products and the aggregate BEFORE any allocation.
    /// Returned bytes are a request/charge estimate, not measured live memory.
    pub fn requested_bytes(self) -> Result<usize, Error> {
        Ok(self.layout()?.total)
    }
}
fn slots<T>(count: usize, make: impl FnMut() -> T) -> Result<Vec<T>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| Error::Capacity)?;
    out.resize_with(count, make);
    Ok(out)
}
/// Caller-owned allocations. `'source`/`'id` refer ONLY to external Source and
/// Instance owners eventually borrowed by real material/replay slots. There is
/// no reference to self and no internal Source/Instance constructor.
/// Storage is issued once; recreating an epoch never silently clears old replay
/// or source state or claims an old native/worker obligation has terminated.
#[must_use = "lend in an outer session scope; drop actual Runtime/loans only after real cleanup"]
pub struct Pools<'source, 'id> {
    policy: Policy,
    routes: CompactStorage,
    probes: Vec<ProbeSlot>,
    sources: Vec<SourceSlot>,
    send: Vec<SendSlot<'source, 'id>>,
    receive: Vec<ReceiveSlot<'source, 'id>>,
    replay_peers: Vec<PeerSlot<'id>>,
    replay_nonces: Vec<NonceSlot<'id>>,
    receive_plan: ReceivePlan,
    observed: Observation,
}
impl fmt::Debug for Pools<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DvPools")
            .field("policy", &self.policy)
            .field("memory", &self.observed)
            .field("contents", &"[REDACTED]")
            .finish()
    }
}
impl<'source, 'id> Pools<'source, 'id> {
    /// Fallibly allocate bounded route, probe, material and replay metadata.
    /// No key/nonce/source/crypto, worker, timer, entropy or IO is invoked.
    pub fn new(policy: Policy) -> Result<Self, Error> {
        let layout = policy.layout()?;
        let routes = CompactStorage::new(policy.routes)?;
        let probes = slots(policy.probes, ProbeSlot::empty)?;
        let sources = slots(policy.sources, SourceSlot::empty)?;
        let send = slots(policy.send_materials, SendSlot::new)?;
        let receive = slots(policy.receive_materials, ReceiveSlot::new)?;
        let replay_peers = slots(policy.replay_peers, PeerSlot::new)?;
        let replay_nonces = slots(policy.replay_nonces, NonceSlot::new)?;
        let metadata_reserved = sum(&[
            routes.memory().slot_bytes,
            bytes::<ProbeSlot>(probes.capacity())?,
            bytes::<SourceSlot>(sources.capacity())?,
            bytes::<SendSlot<'source, 'id>>(send.capacity())?,
            bytes::<ReceiveSlot<'source, 'id>>(receive.capacity())?,
            bytes::<PeerSlot<'id>>(replay_peers.capacity())?,
            bytes::<NonceSlot<'id>>(replay_nonces.capacity())?,
        ])?;
        let reserved = add(layout.inline, metadata_reserved)?;
        let charged = add(reserved, layout.route_paths)?;
        if charged > policy.max_total_bytes {
            return Err(Error::Capacity);
        }
        // Seven slot arrays and the route index.
        let allocations = 8;
        let observed = Observation {
            metadata: Usage {
                requested: layout.metadata,
                reserved: metadata_reserved,
            },
            route_path_budget_bytes: layout.route_paths,
            inline_bytes: layout.inline,
            requested_bytes: layout.total,
            reserved_bytes: reserved,
            charged_bytes: charged,
            allocations,
            lent: false,
        };
        Ok(Self {
            policy,
            routes,
            probes,
            sources,
            send,
            receive,
            replay_peers,
            replay_nonces,
            receive_plan: layout.receive,
            observed,
        })
    }
    /// Explicit immutable policy; no stored source/key value is exposed.
    pub const fn policy(&self) -> Policy {
        self.policy
    }
    /// Construction and lending capacity snapshot.
    pub const fn observation(&self) -> Observation {
        self.observed
    }
    /// Lend all actual empty caller fields directly to the real Runtime.
    /// The returned lifetime borrows self; Runtime/proof loans must end before
    /// these allocations can move/drop. No buffer body is moved into self-ref.
    pub fn storage(&mut self) -> Result<Storage<'_, 'source, 'id, '_>, Error> {
        self.storage_observed().map(|(storage, _)| storage)
    }
    /// Lend the same storage with its capacity snapshot. Lending allocates nothing.
    pub fn storage_observed(
        &mut self,
    ) -> Result<(Storage<'_, 'source, 'id, '_>, Observation), Error> {
        if self.observed.lent {
            return Err(Error::Conflict);
        }
        self.observed.lent = true;
        Ok((
            Storage {
                routes: &mut self.routes,
                probes: self.probes.as_mut_slice(),
                sources: self.sources.as_mut_slice(),
                send: self.send.as_mut_slice(),
                receive: self.receive.as_mut_slice(),
                replay_peers: self.replay_peers.as_mut_slice(),
                replay_nonces: self.replay_nonces.as_mut_slice(),
                receive_buffers: self.receive_plan.buffers(),
            },
            self.observed,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions compare capacity accounting before and after the one storage loan"
    )]
    fn route_allowance_is_charged_without_allocating_paths() -> Result<(), Error> {
        let defaults = Policy::default();
        let required = defaults.requested_bytes()?;
        let too_small = Policy {
            max_total_bytes: required - 1,
            ..defaults
        };
        assert!(matches!(Pools::new(too_small), Err(Error::Capacity)));

        let mut pools = Pools::new(defaults)?;
        let before = pools.observation();
        assert_eq!(
            before.charged_bytes - before.reserved_bytes,
            before.route_path_budget_bytes
        );
        let (storage, after) = pools.storage_observed()?;
        let routes = storage.routes.memory();
        assert_eq!(routes.path_bytes, 0);
        assert_eq!(after.route_path_budget_bytes, routes.path_budget_bytes);
        assert_eq!(after.reserved_bytes, before.reserved_bytes);
        assert_eq!(after.charged_bytes, before.charged_bytes);
        assert_eq!(after.allocations, before.allocations);
        assert!(after.charged_bytes <= defaults.max_total_bytes);
        Ok(())
    }
}
