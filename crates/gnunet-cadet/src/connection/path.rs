//! A whole CREATE path with a validated local hop.

use gnunet_types::Error;
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE,
    cadet_peer::{CONNECTION_CREATE_PREFIX, PathPeers},
};

const MAX_PATH_PEERS: usize = (MAX_MESSAGE_SIZE - CONNECTION_CREATE_PREFIX) / size_of::<[u8; 32]>();

#[derive(Clone, Copy)]
pub(super) struct RoutePath<const P: usize> {
    peers: [[u8; 32]; P],
    // A CREATE frame's 16-bit size bounds both values.
    length: u16,
    local_hop: u16,
}

impl<const P: usize> RoutePath<P> {
    pub(super) fn new(path: PathPeers<'_>, local: [u8; 32]) -> Result<Self, Error> {
        let length = path.len();
        if length < 2 {
            return Err(Error::Malformed);
        }
        if length > P || length > MAX_PATH_PEERS {
            return Err(Error::TooLarge);
        }
        let mut peers = [[0; 32]; P];
        let mut local_hop = None;
        for (index, peer) in path.iter().enumerate() {
            if peers[..index].contains(&peer) {
                return Err(Error::Malformed);
            }
            peers[index] = peer;
            if peer == local {
                local_hop = Some(index as u16);
            }
        }
        Ok(Self {
            peers,
            length: length as u16,
            local_hop: local_hop.ok_or(Error::Authentication)?,
        })
    }

    pub(super) fn as_slice(&self) -> &[[u8; 32]] {
        &self.peers[..self.len()]
    }

    pub(super) const fn len(&self) -> usize {
        self.length as usize
    }

    pub(super) const fn create_len(&self) -> usize {
        CONNECTION_CREATE_PREFIX + self.len() * size_of::<[u8; 32]>()
    }

    pub(super) const fn position(&self) -> usize {
        self.local_hop as usize
    }

    pub(super) const fn at_origin(&self) -> bool {
        self.local_hop == 0
    }

    pub(super) const fn at_destination(&self) -> bool {
        self.local_hop + 1 == self.length
    }

    pub(super) const fn origin(&self) -> &[u8; 32] {
        &self.peers[0]
    }

    pub(super) const fn destination(&self) -> &[u8; 32] {
        &self.peers[self.len() - 1]
    }

    pub(super) fn previous(&self) -> Option<&[u8; 32]> {
        self.position().checked_sub(1).map(|i| &self.peers[i])
    }

    pub(super) fn next(&self) -> Option<&[u8; 32]> {
        self.as_slice().get(self.position() + 1)
    }
}
