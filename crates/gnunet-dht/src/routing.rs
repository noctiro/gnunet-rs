//! Allocation-free R5N peer filtering and routing decisions.
//!
//! Peer filters use the official 128-byte, 16-position peer-key Bloom scheme,
//! independently of BLOCK result groups. Candidate admission/authentication is
//! the underlay owner's responsibility; this planner cannot create a session.
use core::{cmp::Ordering, num::NonZeroUsize};
use gnunet_hash::hash512;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::dht::PEER_BLOOM_LEN;

pub(crate) mod roster;
use roster::Roster;

/// Maximum desired replication/outdegree in the official R5N profile.
pub const MAX_REPLICATION: usize = 16;
const BUCKET_COUNT: usize = 64 * u8::BITS as usize;
/// Official peer Bloom filter, including its false-positive semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerBloom([u8; PEER_BLOOM_LEN]);
impl PeerBloom {
    /// Start an empty visited-peer filter.
    #[must_use]
    pub const fn empty() -> Self {
        Self([0; PEER_BLOOM_LEN])
    }
    /// Retain the exact untrusted filter bytes, without treating a match as proof.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PEER_BLOOM_LEN]) -> Self {
        Self(bytes)
    }
    /// Official serialized bits.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PEER_BLOOM_LEN] {
        &self.0
    }
    /// Insert SHA512(public identity), using sixteen big-endian uint32 positions.
    pub fn insert_key(&mut self, key: &[u8; 64]) {
        for (byte, mask) in Self::locations(key) {
            self.0[byte] |= mask;
        }
    }
    /// A possible membership match, never an identity/authentication decision.
    #[must_use]
    pub fn contains_key(&self, key: &[u8; 64]) -> bool {
        Self::locations(key).all(|(byte, mask)| self.0[byte] & mask != 0)
    }

    fn locations(key: &[u8; 64]) -> impl Iterator<Item = (usize, u8)> + '_ {
        const BYTE_BITS: usize = u8::BITS as usize;
        const FILTER_BITS: u32 = (PEER_BLOOM_LEN * BYTE_BITS) as u32;
        key.as_chunks::<{ size_of::<u32>() }>()
            .0
            .iter()
            .map(|word| {
                let bit = (u32::from_be_bytes(*word) % FILTER_BITS) as usize;
                (bit / BYTE_BITS, 1 << (bit % BYTE_BITS))
            })
    }
}

impl Default for PeerBloom {
    fn default() -> Self {
        Self::empty()
    }
}
/// Official routing key is SHA512 over exactly the 32 public identity bytes.
#[must_use]
pub fn peer_key(identity: &[u8; 32]) -> [u8; 64] {
    hash512(identity)
}
/// Compare XOR distances as unsigned 512-bit big-endian integers.
#[must_use]
pub fn distance_cmp(a: &[u8; 64], b: &[u8; 64], target: &[u8; 64]) -> Ordering {
    a.iter()
        .zip(b)
        .zip(target)
        .map(|((&a, &b), &t)| (a ^ t).cmp(&(b ^ t)))
        .find(|x| *x != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}
/// First differing bit, counted from the most significant bit; equal keys yield None.
#[must_use]
pub fn bucket(local: &[u8; 64], peer: &[u8; 64]) -> Option<usize> {
    local
        .iter()
        .zip(peer)
        .enumerate()
        .find_map(|(i, (&a, &b))| {
            let x = a ^ b;
            (x != 0).then(|| i * 8 + x.leading_zeros() as usize)
        })
}
/// Validated finite log2 network-size estimate, with reference bootstrap minimum.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Estimate(f64);
impl Estimate {
    /// Reject non-finite external estimates; finite small values clamp to 0.5.
    pub fn new(log2: f64) -> Result<Self, Error> {
        if !log2.is_finite() {
            return Err(Error::InvalidInput);
        }
        Ok(Self(log2.max(0.5)))
    }
    /// Current clamped logarithm.
    #[must_use]
    pub const fn log2(self) -> f64 {
        self.0
    }
    /// Whether this hop is still in the random-walk phase.
    #[must_use]
    pub fn random_walk(self, hop: u16) -> bool {
        f64::from(hop) < self.0
    }
    /// R5N probabilistic outdegree for one uniform 32-bit draw.
    /// Replication zero means one; replication is capped at sixteen. The exact
    /// documented real-valued expression is used rather than a private TTL.
    #[must_use]
    pub fn fanout(self, hop: u16, replication: u16, draw: u32) -> usize {
        let hop = f64::from(hop);
        if hop > self.0 * 4.0 {
            return 0;
        }
        if self.beyond_probabilistic_range(hop) {
            return 1;
        }
        let r = f64::from(replication.clamp(1, MAX_REPLICATION as u16) - 1);
        let target = 1.0 + r / (self.0 + r * hop);
        let whole = target as usize;
        let fractional = target - whole as f64;
        let extra = f64::from(draw) / 4_294_967_296.0 < fractional;
        (whole + usize::from(extra)).min(MAX_REPLICATION)
    }

    fn beyond_probabilistic_range(self, hop: f64) -> bool {
        hop > self.0 * 2.0
    }
}

/// The operation and current network estimate used to choose its R5N fanout.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Forwarding {
    /// Validated logarithmic estimate of the current network size.
    pub estimate: Estimate,
    /// Number of hops already taken by the message.
    pub hop: u16,
    /// Requested replication, normalized by the official R5N fanout rule.
    pub replication: u16,
}

impl Forwarding {
    fn fanout(self, entropy: &mut impl Entropy) -> Result<usize, Error> {
        let draw = if self.replication <= 1
            || self
                .estimate
                .beyond_probabilistic_range(f64::from(self.hop))
        {
            0
        } else {
            random(entropy)? as u32
        };
        Ok(self.estimate.fanout(self.hop, self.replication, draw))
    }

    fn random_walk(self) -> bool {
        self.estimate.random_walk(self.hop)
    }
}
/// One already admitted peer candidate. `origin` remains the caller's original
/// underlay/session capability; identity bytes do not reconstruct that authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<T> {
    /// Original authenticated/explicitly profiled session token.
    pub origin: T,
    key: [u8; 64],
}
impl<T> Candidate<T> {
    /// Bind an original session to its routing key once, for reuse across plans.
    pub fn new(origin: T, identity: &[u8; 32]) -> Self {
        Self {
            origin,
            key: peer_key(identity),
        }
    }

    /// SHA-512 routing key of the peer's original public identity.
    #[must_use]
    pub const fn key(&self) -> &[u8; 64] {
        &self.key
    }
}

struct SliceRoster<'a, T> {
    local: &'a [u8; 64],
    peers: &'a [Candidate<T>],
    bucket_size: usize,
}

impl<T> SliceRoster<'_, T> {
    fn bucket_slots(&self) -> BucketSlots<'_> {
        BucketSlots::new(self.local, self.bucket_size)
    }

    fn admitted_rows(&self) -> impl Iterator<Item = &Candidate<T>> {
        let mut slots = self.bucket_slots();
        self.peers
            .iter()
            .filter(move |candidate| slots.claim(candidate.key()))
    }
}

impl<T: Copy> Roster for SliceRoster<'_, T> {
    type Origin = T;

    fn slots(&self) -> usize {
        self.peers.len()
    }

    fn at(&self, index: usize) -> (T, &[u8; 64]) {
        let row = &self.peers[index];
        (row.origin, row.key())
    }

    fn admitted_indices(&self) -> impl Iterator<Item = usize> + '_ {
        let mut slots = self.bucket_slots();
        self.peers
            .iter()
            .enumerate()
            .filter_map(move |(index, row)| slots.claim(row.key()).then_some(index))
    }

    fn admitted(&self) -> impl Iterator<Item = (T, &[u8; 64])> + '_ {
        self.admitted_rows().map(|row| (row.origin, row.key()))
    }
}

/// Atomic routing plan; failure exposes no partially updated external Bloom filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan<T: Copy> {
    recipients: Recipients<T>,
    bloom: PeerBloom,
}

/// Original sessions selected for one forwarding turn, in wire queue order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Recipients<T: Copy> {
    selected: [Option<T>; MAX_REPLICATION],
    len: usize,
}

impl<T: Copy> Recipients<T> {
    pub(crate) fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.selected[..self.len].iter().flatten().copied()
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

impl<T: Copy> Plan<T> {
    fn push(&mut self, origin: T, key: &[u8; 64]) {
        self.recipients.selected[self.recipients.len] = Some(origin);
        self.recipients.len += 1;
        self.bloom.insert_key(key);
    }

    /// Selected distinct original sessions, in forwarding order.
    pub fn selected(&self) -> impl Iterator<Item = T> + '_ {
        self.recipients.iter()
    }
    /// Filter after inserting local identity and all selected destinations.
    #[must_use]
    pub const fn bloom(&self) -> &PeerBloom {
        &self.bloom
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn len(&self) -> usize {
        self.recipients.len()
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn into_parts(self) -> (Recipients<T>, PeerBloom) {
        (self.recipients, self.bloom)
    }
}
/// Construct one bounded plan. At most `bucket_size` original candidates from
/// each of the 512 buckets are eligible. Source fallback is eight; the shipped
/// normal configuration explicitly selects four. The caller supplies this policy.
/// Entropy refusal leaves all caller-owned candidates/filter untouched.
pub fn plan<T: Copy>(
    local: &[u8; 32],
    target: &[u8; 64],
    candidates: &[Candidate<T>],
    visited: PeerBloom,
    forwarding: Forwarding,
    bucket_size: usize,
    entropy: &mut impl Entropy,
) -> Result<Plan<T>, Error> {
    let local = peer_key(local);
    let roster = SliceRoster {
        local: &local,
        peers: candidates,
        bucket_size,
    };
    Selection::new(&local, target).plan(&roster, visited, forwarding, entropy)
}
/// Whether local is no farther than every eligible unfiltered candidate.
#[must_use]
pub fn am_closest<T>(
    local: &[u8; 32],
    target: &[u8; 64],
    candidates: &[Candidate<T>],
    visited: Option<&PeerBloom>,
    bucket_size: usize,
) -> bool {
    let local = peer_key(local);
    let roster = SliceRoster {
        local: &local,
        peers: candidates,
        bucket_size,
    };
    Selection::new(&local, target).am_closest(roster.admitted_rows().map(Candidate::key), visited)
}

/// Admit the first original peers in each XOR bucket before visited filtering.
pub(crate) struct BucketSlots<'a> {
    local: &'a [u8; 64],
    limit: usize,
    counts: [usize; BUCKET_COUNT],
}

impl<'a> BucketSlots<'a> {
    pub(crate) const fn new(local: &'a [u8; 64], limit: usize) -> Self {
        Self {
            local,
            limit,
            counts: [0; BUCKET_COUNT],
        }
    }

    pub(crate) fn claim(&mut self, key: &[u8; 64]) -> bool {
        let Some(index) = bucket(self.local, key) else {
            return false;
        };
        let count = &mut self.counts[index];
        if *count == self.limit {
            return false;
        }
        *count += 1;
        true
    }
}

pub(crate) struct Selection<'a> {
    local: &'a [u8; 64],
    target: &'a [u8; 64],
}

impl<'a> Selection<'a> {
    pub(crate) const fn new(local: &'a [u8; 64], target: &'a [u8; 64]) -> Self {
        Self { local, target }
    }

    pub(crate) fn plan<R: Roster>(
        &self,
        candidates: &R,
        visited: PeerBloom,
        forwarding: Forwarding,
        entropy: &mut impl Entropy,
    ) -> Result<Plan<R::Origin>, Error> {
        let mut result = Plan {
            recipients: Recipients {
                selected: [None; MAX_REPLICATION],
                len: 0,
            },
            bloom: visited,
        };
        result.bloom.insert_key(self.local);
        let count = forwarding.fanout(entropy)?;
        if count == 0 {
            return Ok(result);
        }
        if forwarding.random_walk() {
            roster::random_walk(candidates, &mut result, count, entropy)?;
        } else {
            for _ in 0..count {
                let Some((origin, key)) = self.closest(candidates.admitted(), &result.bloom) else {
                    break;
                };
                result.push(origin, key);
            }
        }
        Ok(result)
    }

    fn closest<'keys, T>(
        &self,
        candidates: impl Iterator<Item = (T, &'keys [u8; 64])>,
        visited: &PeerBloom,
    ) -> Option<(T, &'keys [u8; 64])> {
        let mut chosen: Option<(T, &[u8; 64])> = None;
        for (origin, key) in candidates {
            if visited.contains_key(key) {
                continue;
            }
            if chosen
                .as_ref()
                .is_none_or(|(_, best)| distance_cmp(key, best, self.target) == Ordering::Less)
            {
                chosen = Some((origin, key));
            }
        }
        chosen
    }

    pub(crate) fn am_closest<'keys>(
        &self,
        keys: impl IntoIterator<Item = &'keys [u8; 64]>,
        visited: Option<&PeerBloom>,
    ) -> bool {
        !keys.into_iter().any(|key| {
            !visited.is_some_and(|b| b.contains_key(key))
                && distance_cmp(key, self.local, self.target) == Ordering::Less
        })
    }
}

fn random(entropy: &mut impl Entropy) -> Result<u64, Error> {
    let mut bytes = [0; 8];
    entropy.fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(u64::from_be_bytes(bytes))
}
fn uniform(entropy: &mut impl Entropy, bound: NonZeroUsize) -> Result<usize, Error> {
    let bound = bound.get() as u64;
    if bound == 1 {
        return Ok(0);
    }
    // Rejection sampling avoids modulo bias.
    let threshold = bound.wrapping_neg() % bound;
    for _ in 0..64 {
        let value = random(entropy)?;
        if value >= threshold {
            return Ok((value % bound) as usize);
        }
    }
    Err(Error::Entropy)
}
