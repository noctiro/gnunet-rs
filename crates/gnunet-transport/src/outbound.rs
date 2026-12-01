//! Owned original transmissions and bounded peer-bound remote acknowledgement state.
//! Local communicator callbacks deliberately remain a separate engine owner.
use crate::ClientId;
use gnunet_types::Error;

mod acknowledgements;
mod coverage;
mod packet;
pub(crate) use acknowledgements::{Book, PreparedRecord, RecordId};
pub(crate) use coverage::{Coverage, Span};
pub use packet::CORE_SEND_HEADROOM;
pub(crate) use packet::{Packet, Payload, SendPrefix};

pub(crate) const LOCAL_HANDOFF_TIMEOUT: u64 = 5_000_000;
pub(crate) const RETENTION: u64 = 4 * 60 * 1_000_000;

#[derive(Clone, Copy)]
pub(crate) struct FragmentSend {
    pub(crate) id: [u8; 8],
    pub(crate) offset: usize,
}

#[derive(Clone, Copy)]
pub(crate) enum Traffic {
    Payload,
    Control,
    DvPayload,
    /// Carried DV control traffic still uses ordinary fragmentation and capacity.
    DvFlowExempt,
}

impl Traffic {
    pub(crate) const fn is_control(self) -> bool {
        matches!(self, Self::Control)
    }

    pub(crate) const fn is_transfer(self) -> bool {
        matches!(self, Self::DvPayload | Self::DvFlowExempt)
    }

    pub(crate) const fn bypasses_flow(self) -> bool {
        matches!(self, Self::Control | Self::DvFlowExempt)
    }
}

/// The immutable original belongs to the local submitter until explicit retirement.
pub(crate) struct Job {
    pub(crate) id: u64,
    pub(crate) route: Option<u64>,
    // Peer rows keep the same slot for the life of this Engine.
    pub(crate) peer_slot: usize,
    pub(crate) message: Payload,
    pub(crate) fragment: Option<FragmentSend>,
    pub(crate) origin: Option<ClientId>,
    pub(crate) core: Option<ClientId>,
    pub(crate) traffic: Traffic,
    pub(crate) preferences: u32,
    pub(crate) coverage: Option<Coverage>,
    pub(crate) whole_sent: bool,
    pub(crate) expires: u64,
    pub(crate) deferred: Option<Error>,
}
impl Job {
    pub(crate) fn charge(&self) -> usize {
        self.message.charge()
    }
    pub(crate) fn fresh_offset(&self) -> usize {
        self.fragment.map_or(
            if self.whole_sent {
                self.message.len()
            } else {
                0
            },
            |f| f.offset,
        )
    }
    pub(crate) fn fresh(&self) -> bool {
        self.fresh_offset() < self.message.len()
    }
    pub(crate) fn complete(&self) -> bool {
        !self.fresh() && self.coverage.as_ref().is_none_or(Coverage::complete)
    }
}
