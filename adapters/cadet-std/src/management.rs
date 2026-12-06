//! Bounded official CADET management snapshots and original MQ/query effects.
//! A snapshot provider supplies real directory facts; no missing-provider END,
//! private query RID, application credit or channel payload is synthesized.
#[cfg(feature = "peer-engine")]
pub(crate) mod capture;
mod directory;
mod stream;

pub use directory::{Directory, Snapshot};
pub(crate) use stream::Stream;
pub use stream::{Event, Output, Query, Report, Terminal};

use gnunet_types::Error;
use gnunet_wire::official::{
    HEADER_LEN, MessageHeader,
    cadet::{Request, Response},
};

/// Official independent-MQ operation. GetChannel is deliberately unsupported:
/// the pinned official service registers no producer/handler for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// All actually known peers, terminated by PeersEnd.
    Peers,
    /// All actually allocated tunnels, terminated by TunnelsEnd.
    Tunnels,
    /// Known indirect paths to the requested peer, terminated by PathsEnd.
    Paths([u8; 32]),
}
impl Kind {
    pub(crate) fn request(request: Request<'_>) -> Option<Self> {
        match request {
            Request::ListPeers => Some(Self::Peers),
            Request::ListTunnels => Some(Self::Tunnels),
            Request::GetPath { peer } => Some(Self::Paths(peer)),
            _ => None,
        }
    }
    fn end(self) -> Response<'static> {
        match self {
            Self::Peers => Response::PeersEnd,
            Self::Tunnels => Response::TunnelsEnd,
            Self::Paths(_) => Response::PathsEnd,
        }
    }
}
pub(crate) fn decode_query(bytes: &[u8]) -> Result<Option<Kind>, Error> {
    use gnunet_wire::official::message_type as mt;
    let header = MessageHeader::decode(bytes)?;
    if matches!(
        header.message_type(),
        mt::CADET_LOCAL_REQUEST_INFO_PEERS
            | mt::CADET_LOCAL_REQUEST_INFO_TUNNELS
            | mt::CADET_LOCAL_REQUEST_INFO_PATH
    ) {
        return Ok(Kind::request(Request::decode(bytes)?));
    }
    Ok(None)
}
/// Explicit whole-query and directory bounds. Temporary directory storage is
/// bounded by records/path_identities; frozen wire storage by snapshot_bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum classified management MQs, each with at most one active query.
    pub queries: usize,
    /// Maximum regular directory rows and emitted response entries, including END.
    pub records: usize,
    /// Total peer identities retained across distinct oriented paths.
    pub path_identities: usize,
    /// Maximum frozen wire storage for one query, including spare capacity.
    pub snapshot_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            queries: 4,
            records: 4096,
            path_identities: 8192,
            snapshot_bytes: 262_144,
        }
    }
}
impl Limits {
    /// Validate only actual finite local bounds; this grants no snapshot.
    pub fn validate(self) -> Result<(), Error> {
        if self.queries == 0
            || !(1..=usize::from(u16::MAX)).contains(&self.records)
            || self.path_identities == 0
            || self.snapshot_bytes < HEADER_LEN
        {
            return Err(Error::InvalidInput);
        }
        self.path_identities
            .checked_mul(size_of::<[u8; 32]>())
            .ok_or(Error::Overflow)?;
        Ok(())
    }
}
