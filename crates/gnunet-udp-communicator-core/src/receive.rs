//! Bounded authenticated receive windows and an explicit durable replay boundary.
use crate::{
    Identity, PeerId,
    master::Master,
    plaintext::Plaintext,
    wire::{Ack, Body, Control},
};
use alloc::{collections::VecDeque, vec::Vec};
use core::ops::Range;
use gnunet_session_crypto::{Prk, session};
use gnunet_types::Error;
use zeroize::Zeroizing;
mod boxed;
mod initial;
mod keys;
use keys::{KeyCache, Position, Slot};
pub use {boxed::PreparedBox, initial::PreparedInitial};

// Ordinary UDP packets fit this independent finite wire extent. The configured
// BOX rotation threshold is not a packet-size limit; jumbograms are unsupported.
const MAX_PACKET_BYTES: usize = u16::MAX as usize;
/// Native implementation must return success only after a durable strictly-newer
/// timestamp commit in this exact local-identity/remote-peer namespace. It must
/// preserve Storage/OutcomeUnknown/Replay errors and never claim a read/write is
/// durable. Volatile unit implementations are not persistent replay evidence.
pub trait ReplayStore {
    /// Commit the authenticated timestamp, rejecting old/equal values.
    fn commit(&mut self, local: PeerId, peer: PeerId, monotonic: u64) -> Result<(), Error>;
}
/// Explicit bounded receive policy, independent of C's internal maps/tasks.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Maximum overlapping masters for this authenticated peer owner (at least2).
    pub secrets: usize,
    /// Positive BOX-byte retirement threshold per master. Initial KX is not
    /// charged; the authenticated whole BOX reaching it is delivered first.
    pub maximum_secret_bytes: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            secrets: 256,
            maximum_secret_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}
struct Window {
    master: Master,
    cmac: [u8; 64],
    keys: KeyCache,
    bytes: u64,
}
struct RekeyPlan {
    window: Option<Window>,
    ack: Option<Ack>,
    protect: Option<usize>,
}
impl Window {
    fn new(master: Prk, cmac: [u8; 64]) -> Result<Self, Error> {
        let keys = KeyCache::new(&master)?;
        Ok(Self {
            master: Master::new(master)?,
            cmac,
            keys,
            bytes: 0,
        })
    }
    fn consume(&mut self, slot: Position, bytes: u64) {
        self.keys.consume(slot);
        self.bytes = bytes;
    }
    fn ack(&self) -> Ack {
        Ack {
            allowed: self.keys.granted(),
            cmac: self.cmac,
        }
    }
}
/// Borrowed selector changes from a prepared receive. Each entry represents one
/// cached key, including repeated IDs. Apply removals before additions and only
/// after a successful commit. Consuming a key alone keeps its ID for replay lookup.
#[derive(Clone, Copy)]
pub struct SelectorChanges<'plan> {
    removed: [&'plan [Slot]; 3],
    added: [&'plan [Slot]; 2],
}
impl<'plan> SelectorChanges<'plan> {
    /// Public selectors leaving the receive cache, including used keys.
    pub fn removed(self) -> impl Iterator<Item = &'plan [u8; 32]> + Clone {
        self.removed.into_iter().flatten().map(|slot| &slot.kid)
    }

    /// Public selectors entering the receive cache.
    pub fn added(self) -> impl Iterator<Item = &'plan [u8; 32]> + Clone {
        self.added.into_iter().flatten().map(|slot| &slot.kid)
    }

    /// Number of entries removed by this commit.
    #[must_use]
    pub fn removed_count(self) -> usize {
        self.removed.into_iter().map(<[_]>::len).sum()
    }

    /// Number of entries added by this commit.
    #[must_use]
    pub fn added_count(self) -> usize {
        self.added.into_iter().map(<[_]>::len).sum()
    }
}
/// Sizes of the effects that a receive commit will publish. These dimensions
/// let adapters reserve storage without borrowing uncommitted payload or ACKs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveLayout {
    message_bytes: Option<usize>,
    acknowledgements: usize,
    incoming_ack: bool,
}
impl ReceiveLayout {
    /// Exact size of the application message, excluding control and padding.
    #[must_use]
    pub const fn message_bytes(self) -> Option<usize> {
        self.message_bytes
    }
    /// Number of outgoing ACKs, in the range zero through two.
    #[must_use]
    pub const fn acknowledgements(self) -> usize {
        self.acknowledgements
    }

    /// Whether admission releases a peer-issued ACK for an outgoing master.
    #[must_use]
    pub const fn has_incoming_ack(self) -> bool {
        self.incoming_ack
    }
}
/// Committed receive effects besides the application bytes in the output buffer.
#[derive(Debug)]
pub struct ReceiveEffects {
    /// Peer-issued ACK to apply to the original outgoing master, if present.
    pub incoming_ack: Option<Ack>,
    /// Locally generated grants for cached keys, in publication order.
    pub acknowledgements: [Option<Ack>; 2],
}

impl ReceiveEffects {
    fn layout(&self, payload: &Payload<'_>) -> ReceiveLayout {
        ReceiveLayout {
            message_bytes: payload.message.as_ref().map(Range::len),
            acknowledgements: self.acknowledgements.iter().flatten().count(),
            incoming_ack: self.incoming_ack.is_some(),
        }
    }
}

/// Authenticated application bytes, erased with all spare capacity on drop.
/// Incoming/outgoing ACKs are distinct and never represent native1210 completion.
#[derive(Debug)]
pub struct Received {
    message: Option<Zeroizing<Vec<u8>>>,
    /// Optional peer-issued ACK to be applied to the original outgoing master.
    pub incoming_ack: Option<Ack>,
    /// Up to two locally prepared ACKs, only for keys already fully cached here.
    /// Native IPC admission/transmission remains an explicit subsequent effect.
    pub acknowledgements: [Option<Ack>; 2],
}
impl Received {
    fn capture(
        size: Option<usize>,
        commit: impl FnOnce(&mut Vec<u8>) -> Result<ReceiveEffects, Error>,
    ) -> Result<Self, Error> {
        let mut message = Zeroizing::new(Vec::new());
        if let Some(size) = size {
            message
                .try_reserve_exact(size)
                .map_err(|_| Error::Capacity)?;
        }
        let effects = commit(&mut message)?;
        Ok(Self {
            message: size.map(|_| message),
            incoming_ack: effects.incoming_ack,
            acknowledgements: effects.acknowledgements,
        })
    }
    /// Exact first application message, excluding control headers and padding.
    #[must_use]
    pub fn message(&self) -> Option<&[u8]> {
        self.message.as_deref().map(Vec::as_slice)
    }
}
struct Payload<'scratch> {
    plaintext: Plaintext<'scratch>,
    message: Option<Range<usize>>,
}

impl Payload<'_> {
    fn message_range(body: &Body<'_>, plaintext_bytes: usize) -> Option<Range<usize>> {
        // Body decoding places the whole message immediately before the padding.
        let end = plaintext_bytes - body.padding.len();
        body.message.map(|message| end - message.len()..end)
    }

    fn check_capacity(&self, spare: usize) -> Result<(), Error> {
        if self
            .message
            .as_ref()
            .is_some_and(|range| range.len() > spare)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn append_to(self, output: &mut Vec<u8>) {
        if let Some(range) = self.message {
            output.extend_from_slice(&self.plaintext.bytes()[range]);
        }
    }
}
/// Incoming secrets for one local namespace and authenticated remote peer.
/// KID lookup is peer-bound but not tied to UDP source-address bytes, matching
/// legitimate NAT/backchannel routing. A host still owns every actual endpoint.
pub struct Receiver {
    local: PeerId,
    peer: PeerId,
    policy: Policy,
    windows: VecDeque<Window>,
    closed: bool,
}
impl Receiver {
    /// Configure a bounded master table without allocating for unused masters.
    /// Window storage and key caches are prepared before admitting each master.
    pub fn new(local: PeerId, peer: PeerId, policy: Policy) -> Result<Self, Error> {
        if policy.secrets < 2 || policy.maximum_secret_bytes == 0 {
            return Err(Error::InvalidInput);
        }
        policy
            .secrets
            .checked_mul(KeyCache::CAPACITY)
            .ok_or(Error::Capacity)?;
        Ok(Self {
            local,
            peer,
            policy,
            windows: VecDeque::new(),
            closed: false,
        })
    }
    fn check(&self, identity: &Identity) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Stale);
        }
        if self.local != identity.peer() {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    /// Retained masters; no secret or full key-cache byte exporter exists.
    #[must_use]
    pub fn secrets(&self) -> usize {
        self.windows.len()
    }
    /// Original KIDs not consumed and not pruned from the bounded cache.
    #[must_use]
    pub fn available(&self) -> usize {
        self.windows
            .iter()
            .map(|window| window.keys.available())
            .sum()
    }
    /// Borrow public on-wire KID selectors for a bounded dispatch index. Used
    /// entries remain visible until pruning so the original owner can classify
    /// replay. These bytes contain no master, key, nonce or admission authority.
    pub fn key_ids(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.windows
            .iter()
            .flat_map(|window| window.keys.records().iter().map(|slot| &slot.kid))
    }
    fn contains(&self, cmac: &[u8; 64]) -> Option<usize> {
        self.windows.iter().position(|w| &w.cmac == cmac)
    }
    fn rekey(&self, identity: &Identity, body: &Body<'_>) -> Result<RekeyPlan, Error> {
        let Some(Control::Rekey(header)) = body.control else {
            return Ok(RekeyPlan {
                window: None,
                ack: None,
                protect: None,
            });
        };
        let master = identity.decapsulate_rekey(header.0)?;
        let cmac = session::udp_cmac(&master)?;
        if let Some(index) = self.contains(&cmac) {
            return Ok(RekeyPlan {
                window: None,
                ack: Some(self.windows[index].ack()),
                protect: Some(index),
            });
        }
        let window = Window::new(master, cmac)?;
        let ack = window.ack();
        Ok(RekeyPlan {
            window: Some(window),
            ack: Some(ack),
            protect: None,
        })
    }
    // Victims are chosen while the original table is unchanged, before replay
    // persistence or KID consumption. Removing descending indices never shifts a
    // still-planned index. No allocation/fallible work follows this plan's commit.
    fn victims(&self, adding: usize, protect: Option<usize>) -> Result<[Option<usize>; 2], Error> {
        let remove = self
            .windows
            .len()
            .checked_add(adding)
            .ok_or(Error::Overflow)?
            .saturating_sub(self.policy.secrets);
        if adding > 2 || remove > 2 {
            return Err(Error::Capacity);
        }
        let mut candidates = (0..self.windows.len()).filter(|index| Some(*index) != protect);
        let mut plan = [None; 2];
        for victim in plan.iter_mut().rev().take(remove) {
            *victim = Some(candidates.next().ok_or(Error::Capacity)?);
        }
        Ok(plan)
    }
    fn remove(&mut self, plan: [Option<usize>; 2]) {
        for index in plan.into_iter().flatten() {
            drop(self.windows.remove(index));
        }
    }
    fn victim_keys(&self, plan: [Option<usize>; 2]) -> [&[Slot]; 2] {
        plan.map(|index| index.map_or(&[][..], |index| self.windows[index].keys.records()))
    }
    fn reserve_windows(&mut self, added: usize, removed: usize) -> Result<(), Error> {
        self.windows
            .try_reserve_exact(added.saturating_sub(removed))
            .map_err(|_| Error::Capacity)
    }
    /// Retire this namespace/peer generation and erase all masters immediately.
    pub fn close(&mut self) {
        self.closed = true;
        self.windows = VecDeque::new();
    }
}
