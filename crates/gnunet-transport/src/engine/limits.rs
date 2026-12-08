//! Resource policy shared by local deployment settings and the engine.

use crate::{outbound::Coverage, p2p::Validation};
use gnunet_types::Error;
use gnunet_wire::official::MAX_MESSAGE_SIZE;

/// Explicit finite service resource policy, independent of C container choices.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum physical local IPC clients.
    pub clients: usize,
    /// Maximum communicator peer queues.
    pub queues: usize,
    /// Maximum known peers, confirmed or not. Also bounds a separate pool of
    /// fixed-size application suggestion metadata across all local clients.
    pub peers: usize,
    /// Maximum ordinary local transmissions and queued messages per class.
    pub messages: usize,
    /// Maximum buffered network payload and receive assembly coverage bytes.
    /// Jobs charge retained capacity beyond one fixed communicator prefix;
    /// Held, DV inbox and CORE receive messages charge retained capacity beyond
    /// one fixed CORE prefix; staged virtual frames charge their full capacity.
    /// Message counts separately bound fixed framing reservations and retry bitmaps.
    pub bytes: usize,
    /// Additional control jobs, kept available beyond ordinary work.
    /// Also bounds separate address creation, validation signing and local address pools.
    pub control_messages: usize,
    /// Additional buffered control bytes, independent of payload RAM.
    /// Also bounds retained address requests, signing snapshots and local addresses.
    pub control_bytes: usize,
    /// Maximum simultaneous original-message reassemblies across all peers.
    pub assemblies: usize,
    /// Maximum simultaneous reassemblies attributed to one validated peer.
    pub assemblies_per_peer: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 32,
            queues: 128,
            peers: 64,
            messages: 256,
            bytes: 4 * 1024 * 1024,
            control_messages: 8,
            control_bytes: 4096,
            assemblies: 64,
            assemblies_per_peer: 32,
        }
    }
}

impl Limits {
    /// Preflight the engine's minimum capacities and combined budgets without allocation.
    ///
    /// # Errors
    /// Returns an error if a capacity is too small or a combined budget overflows.
    pub fn validate(self) -> Result<(), Error> {
        self.checked_queue_limit().map(|_| ())
    }

    pub(crate) fn validate_control(self) -> Result<(), Error> {
        if self.control_messages == 0 || self.control_bytes < Validation::WIRE_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    pub(super) const fn message_limit(self, control: bool) -> usize {
        self.messages + if control { self.control_messages } else { 0 }
    }

    pub(super) const fn byte_limit(self, control: bool) -> usize {
        self.bytes + if control { self.control_bytes } else { 0 }
    }

    pub(super) fn checked_queue_limit(self) -> Result<usize, Error> {
        if self.clients == 0
            || self.queues == 0
            || self.peers == 0
            || self.messages < 8
            || self.bytes < MAX_MESSAGE_SIZE
            || self.assemblies == 0
            || self.assemblies_per_peer == 0
        {
            return Err(Error::InvalidInput);
        }
        self.validate_control()?;
        let queues = self
            .messages
            .checked_add(self.control_messages)
            .ok_or(Error::Capacity)?;
        self.bytes
            .checked_add(self.control_bytes)
            .ok_or(Error::Capacity)?;
        self.messages
            .checked_mul(Coverage::bitmap_bytes(MAX_MESSAGE_SIZE))
            .ok_or(Error::Capacity)?;
        Ok(queues)
    }
}
