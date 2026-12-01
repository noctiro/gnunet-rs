use super::*;
use alloc::vec::Vec;
use core::num::NonZeroU64;

mod gossip;
mod peers;
mod suppression;

use gossip::InFlight;
pub use gossip::{Advertisement, Gossip};
pub use peers::Node;
use peers::Peers;
use suppression::Sent;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Change {
    serial: NonZeroU64,
    before: u32,
    after: u32,
}
/// Original connection-hint change. Completion proves only actual local writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Control {
    node: Node,
    change: Change,
}
impl Control {
    /// Original peer row.
    pub const fn node(&self) -> &Node {
        &self.node
    }
    /// Previous whole-written local hint strength.
    pub const fn before(&self) -> u32 {
        self.change.before
    }
    /// New desired hint strength (zero cancels).
    pub const fn after(&self) -> u32 {
        self.change.after
    }
}
struct HelloRow {
    bytes: Vec<u8>,
    expiration: u64,
    addresses: usize,
    suppression_until: u64,
}
struct Row {
    serial: NonZeroU64,
    peer: Peer,
    hello: Option<HelloRow>,
    hello_revision: u64,
    connected: bool,
    connection: u64,
    next: u64,
    cursor: usize,
    sent: Sent,
    gossip: Option<InFlight>,
    // Other recipients' admitted sends pin this source even without a HELLO.
    gossip_references: u16,
    strength: u32,
    control: Option<Change>,
    control_retry: u64,
}

impl Row {
    fn new(peer: Peer, serial: NonZeroU64) -> Self {
        Self {
            serial,
            peer,
            hello: None,
            hello_revision: 0,
            connected: false,
            connection: 0,
            next: 0,
            cursor: 0,
            sent: Sent::default(),
            gossip: None,
            gossip_references: 0,
            strength: 0,
            control: None,
            control_retry: 0,
        }
    }

    fn is_idle(&self) -> bool {
        !self.connected
            && self.hello.is_none()
            && self.gossip.is_none()
            && self.gossip_references == 0
            && self.control.is_none()
            && self.strength == 0
    }
}
/// Alloc-enabled bounded topology engine. The default crate remains noalloc.
/// Each admitted recipient owns its current HELLO suppression mask.
pub struct Engine {
    limits: Limits,
    peers: Peers,
    connected: usize,
    next: u64,
    bytes: usize,
    local: Option<Peer>,
    cursor: usize,
    control_cursor: usize,
    reconsider: u64,
}
fn plus(now: u64, d: u64) -> Result<u64, Error> {
    now.checked_add(d)
        .filter(|n| *n < u64::MAX)
        .ok_or(Error::Overflow)
}
impl Engine {
    /// Set resource bounds. Peer rows and wider suppression masks grow on demand.
    pub fn new(limits: Limits, now: u64) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            peers: Peers::new(limits.peers)?,
            connected: 0,
            next: 0,
            bytes: 0,
            local: None,
            cursor: 0,
            control_cursor: 0,
            reconsider: now,
        })
    }
    /// Heap bytes reserved for wider HELLO suppression masks, excluding inline words.
    pub fn suppression_bytes(&self) -> usize {
        self.peers
            .values()
            .map(|row| row.sent.retained_bytes())
            .sum()
    }

    fn next_serial(&self) -> Result<NonZeroU64, Error> {
        self.next
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)
    }
    /// Actual current own identity from the original PILS observation.
    pub fn set_local(&mut self, peer: Peer, now: u64) -> bool {
        let changed = self.local != Some(peer);
        self.local = Some(peer);
        if changed {
            self.reconsider = now;
        }
        changed
    }
    /// Forget source authority on actual PILS loss, without inventing a replacement.
    pub fn local_lost(&mut self, now: u64) {
        self.local = None;
        self.reconsider = now;
    }
    /// Current actual public identity if one is available.
    pub const fn local(&self) -> Option<Peer> {
        self.local
    }
    /// Current exact original row for this public peer.
    pub fn find(&self, peer: Peer) -> Option<Node> {
        let (slot, row) = self.peers.find(peer)?;
        Some(self.peers.node(slot, row))
    }
    /// Public identity for one original row.
    pub fn peer(&self, node: &Node) -> Result<Peer, Error> {
        Ok(self.peers.original(node)?.peer)
    }
    fn ensure(&mut self, peer: Peer) -> Result<Node, Error> {
        match self.find(peer) {
            Some(node) => Ok(node),
            None => self.insert_row(peer),
        }
    }
    fn insert_row(&mut self, peer: Peer) -> Result<Node, Error> {
        let serial = self.next_serial()?;
        let node = self.peers.insert(peer, serial)?;
        self.next = serial.get();
        Ok(node)
    }
    /// Admit only an actual verified original frame. A byte-identical duplicate
    /// never resets suppression; an accepted new revision resets only that source.
    pub fn learn(&mut self, frame: VerifiedFrame<'_>, now: u64) -> Result<Option<Node>, Error> {
        let verified = frame.verified();
        let hello = verified.hello();
        if now < verified.checked_at().as_micros()
            || hello.expiration().as_micros() <= now
            || hello.address_count() == 0
        {
            return Ok(None);
        }
        if frame.bytes().len() > self.limits.frame_bytes {
            return Err(Error::Capacity);
        }
        let peer = *hello.peer().as_bytes();
        let old = self.peers.find(peer);
        let previous = old.and_then(|(_, row)| row.hello.as_ref());
        let old_size = previous.map_or(0, |h| h.bytes.len());
        if let (Some((slot, row)), Some(prior)) = (old, previous)
            && (prior.bytes == frame.bytes()
                || !(hello.expiration().as_micros() > prior.expiration
                    || hello.address_count() > prior.addresses))
        {
            return Ok(Some(self.peers.node(slot, row)));
        }
        let bytes = self
            .bytes
            .checked_sub(old_size)
            .and_then(|n| n.checked_add(frame.bytes().len()))
            .ok_or(Error::Overflow)?;
        if bytes > self.limits.hello_bytes {
            return Err(Error::Capacity);
        }
        let mut copy = Vec::new();
        copy.try_reserve_exact(frame.bytes().len())
            .map_err(|_| Error::Capacity)?;
        copy.extend_from_slice(frame.bytes());
        let suppression_until = plus(now, self.limits.repeat_interval)?;
        let node = match old {
            Some((slot, row)) => self.peers.node(slot, row),
            None => self.insert_row(peer)?,
        };
        self.install_hello(
            &node,
            HelloRow {
                bytes: copy,
                expiration: hello.expiration().as_micros(),
                addresses: hello.address_count(),
                suppression_until,
            },
        )?;
        self.bytes = bytes;
        self.reconsider = now;
        Ok(Some(node))
    }
    fn install_hello(&mut self, node: &Node, hello: HelloRow) -> Result<(), Error> {
        let row = self.peers.original_mut(node)?;
        // Removing a HELLO does not release original sends for this source.
        row.hello_revision = row.hello_revision.checked_add(1).ok_or(Error::Overflow)?;
        row.hello = Some(hello);
        for row in self.peers.values_mut() {
            row.sent.clear_source(node.slot);
        }
        Ok(())
    }
    /// Actual monitor removal; an active original send keeps its own copied bytes.
    pub fn remove_hello(&mut self, peer: Peer, now: u64) {
        if let Some((slot, _)) = self.peers.find(peer)
            && let Some(row) = self.peers.get_mut(slot)
        {
            if let Some(hello) = row.hello.take() {
                self.bytes -= hello.bytes.len();
            }
            self.reconsider = now;
        }
    }
    /// Actual CORE connection announcement, never a suggestion result.
    pub fn connected(&mut self, peer: Peer, now: u64) -> Result<Node, Error> {
        let node = self.ensure(peer)?;
        let row = self.peers.original_mut(&node)?;
        if !row.connected {
            if row.gossip.is_some() {
                return Err(Error::WouldBlock);
            }
            row.connection = row.connection.checked_add(1).ok_or(Error::Overflow)?;
            row.connected = true;
            self.connected += 1;
            row.next = row.next.max(now);
            self.reconsider = now;
        }
        Ok(node)
    }
    /// Actual CORE disconnection. Old pending gossip is retired only by its
    /// matching original completion/loss receipt, never retagged onto a new peer.
    pub fn disconnected(&mut self, node: &Node, now: u64) -> Result<(), Error> {
        let row = self.peers.original_mut(node)?;
        if row.connected {
            row.connected = false;
            self.connected -= 1;
        }
        self.reconsider = now;
        Ok(())
    }
    /// Physical CORE MQ retired; original send receipts remain separately owned.
    pub fn connections_lost(&mut self, now: u64) {
        if self.connected != 0 {
            for row in self.peers.values_mut() {
                row.connected = false;
            }
            self.connected = 0;
        }
        self.reconsider = now;
    }
    /// Number of current remote actual connections.
    pub fn connections(&self) -> usize {
        let local_connected = self
            .local
            .and_then(|local| self.peers.find(local))
            .is_some_and(|(_, row)| row.connected);
        self.connected - usize::from(local_connected)
    }
    /// Fresh desired hint policy; unchanged actual strength produces no repeated
    /// suggestion and therefore cannot reset TRANSPORT's retry state.
    pub fn control(&mut self, now: u64) -> Result<Option<Control>, Error> {
        if now < self.reconsider {
            return Ok(None);
        }
        let below = self.local.is_some() && self.connections() < self.limits.target;
        for (slot, row) in self.peers.round(self.control_cursor) {
            if row.control.is_some() || now < row.control_retry {
                continue;
            }
            // TRANSPORT may already have current addresses for a public peer,
            // including a disconnected CORE neighbour with no local HELLO row.
            let desired = if below && Some(row.peer) != self.local {
                if row.connected { 2 } else { 1 }
            } else {
                0
            };
            if desired != row.strength {
                return Ok(Some(Control {
                    node: self.peers.node(slot, row),
                    change: Change {
                        serial: self.next_serial()?,
                        before: row.strength,
                        after: desired,
                    },
                }));
            }
        }
        if now >= self.reconsider {
            self.reconsider = plus(now, self.limits.reconsider_interval)?;
        }
        Ok(None)
    }
    /// Actual bounded native control admission, not connection success.
    pub fn control_queued(&mut self, job: &Control) -> Result<(), Error> {
        let next = self.next_serial();
        let row = self.peers.original_mut(&job.node)?;
        if row.control.is_some() || row.strength != job.before() || job.change.serial != next? {
            return Err(Error::Stale);
        }
        self.next = job.change.serial.get();
        row.control = Some(job.change);
        self.control_cursor = job.node.slot.after();
        Ok(())
    }
    /// Both original cancellation/new suggestion frames completely locally written.
    pub fn control_written(&mut self, job: &Control) -> Result<(), Error> {
        let row = self.peers.original_mut(&job.node)?;
        if row.control != Some(job.change) {
            return Err(Error::Stale);
        }
        row.control = None;
        row.strength = job.after();
        Ok(())
    }
    /// Original application MQ physically closed. Its hints are gone; new desired
    /// intent may later be created, with new native source/effect authority.
    pub fn controls_lost(&mut self, now: u64) -> Result<(), Error> {
        let retry = plus(now, self.limits.retry_interval)?;
        for row in self.peers.values_mut() {
            row.strength = 0;
            row.control = None;
            row.control_retry = retry;
        }
        Ok(())
    }
    /// Actual original TRANSPORT source physically retired, independent of clock.
    pub fn controls_retired(&mut self) {
        self.reconsider = 0;
        for row in self.peers.values_mut() {
            row.strength = 0;
            row.control = None;
            row.control_retry = 0;
        }
    }
    /// Remove stale bytes and unused rows, never evict an original active debt.
    pub fn expire(&mut self, now: u64) {
        let bytes = &mut self.bytes;
        self.peers.retain_mut(|row| {
            if row.hello.as_ref().is_some_and(|h| h.expiration <= now)
                && let Some(h) = row.hello.take()
            {
                *bytes -= h.bytes.len();
            }
            !row.is_idle()
        });
    }
    /// Earliest meaningful policy wake; finite host ticks may also observe source IO.
    pub fn next_deadline(&self, now: u64) -> u64 {
        self.peers
            .values()
            .flat_map(|r| {
                r.hello
                    .as_ref()
                    .into_iter()
                    .flat_map(|h| {
                        core::iter::once(h.expiration)
                            .chain((h.suppression_until > now).then_some(h.suppression_until))
                    })
                    .chain((r.connected && r.gossip.is_none() && r.next > now).then_some(r.next))
                    .chain((r.control_retry > now).then_some(r.control_retry))
            })
            .chain(core::iter::once(
                self.reconsider
                    .max(now.saturating_add(self.limits.retry_interval)),
            ))
            .min()
            .unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests;
