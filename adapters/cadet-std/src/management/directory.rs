//! Bounded provider facts and their frozen official response bytes.

use super::{Kind, Limits};
use gnunet_types::Error;
use gnunet_wire::official::{
    HEADER_LEN, MessageHeader,
    cadet::{PeerIdentities, Response},
};
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::{BuildHasher, Hasher},
    num::NonZeroU16,
};

#[derive(Clone, Copy)]
struct Peer {
    id: [u8; 32],
    tunnel: bool,
    channels: u32,
    connections: u32,
    encryption: u16,
    paths: u16,
    last_counted_path: Option<NonZeroU16>,
}
impl Peer {
    fn count_connection(&mut self) -> Result<(), Error> {
        self.connections = self.connections.checked_add(1).ok_or(Error::Overflow)?;
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Path {
    start: usize,
    length: usize,
    same_hash: Option<NonZeroU16>,
    output_offset: u32,
}
fn reserve<T>(values: &mut Vec<T>, additional: usize, limit: usize) -> Result<(), Error> {
    let needed = values
        .len()
        .checked_add(additional)
        .ok_or(Error::Overflow)?;
    if needed > limit {
        return Err(Error::Capacity);
    }
    if needed > values.capacity() {
        let target = values.capacity().saturating_mul(2).max(needed).min(limit);
        values
            .try_reserve_exact(target - values.len())
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}
/// Explicit trusted provider's bounded public metadata directory. Native Node
/// builds it synchronously from its actual Book/Controllers/channel owners.
/// User-constructed facts are not themselves authentication or native evidence.
/// Record/identity limits also bound both indexes; all new-entry allocations are
/// fallible. Hashes are lookup accelerators, never identity/path equality proofs.
pub struct Directory {
    local: [u8; 32],
    limits: Limits,
    peers: Vec<Peer>,
    peer_index: HashMap<[u8; 32], usize>,
    paths: Vec<Path>,
    path_index: HashMap<u64, NonZeroU16>,
    path_hash: RandomState,
    identities: Vec<[u8; 32]>,
}
impl Directory {
    /// Start one actual provider capture. No END is queued by construction.
    pub fn new(local: [u8; 32], limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            local,
            limits,
            peers: Vec::new(),
            peer_index: HashMap::new(),
            paths: Vec::new(),
            path_index: HashMap::new(),
            path_hash: RandomState::new(),
            identities: Vec::new(),
        })
    }
    fn peer(&mut self, id: [u8; 32]) -> Result<usize, Error> {
        if id == self.local {
            return Err(Error::InvalidInput);
        }
        if let Some(index) = self.peer_index.get(&id) {
            return Ok(*index);
        }
        reserve(&mut self.peers, 1, self.limits.records)?;
        self.peer_index
            .try_reserve(1)
            .map_err(|_| Error::Capacity)?;
        let index = self.peers.len();
        self.peers.push(Peer {
            id,
            tunnel: false,
            channels: 0,
            connections: 0,
            encryption: 0,
            paths: 0,
            last_counted_path: None,
        });
        let _previous = self.peer_index.insert(id, index);
        Ok(index)
    }
    /// Observe one actually known peer even if it currently has no path/tunnel.
    pub fn known_peer(&mut self, id: [u8; 32]) -> Result<(), Error> {
        self.peer(id).map(|_| ())
    }
    /// Add a real oriented path excluding the local peer. A direct neighbor is
    /// a one-identity path. Equal paths shared by several CIDs are deduplicated.
    pub fn path(&mut self, peers: &[[u8; 32]]) -> Result<(), Error> {
        self.path_in_order(peers.iter())
    }

    /// Add the origin side of a stored route, starting from the local hop's neighbor.
    #[cfg(any(feature = "peer-engine", test))]
    pub(crate) fn path_reversed(&mut self, peers: &[[u8; 32]]) -> Result<(), Error> {
        self.path_in_order(peers.iter().rev())
    }

    fn path_in_order<'a>(
        &mut self,
        peers: impl ExactSizeIterator<Item = &'a [u8; 32]> + Clone,
    ) -> Result<(), Error> {
        let count = peers.len();
        if count == 0 {
            return Err(Error::InvalidInput);
        }
        u32::try_from(count).map_err(|_| Error::Overflow)?;
        // Hashing selects only a collision chain. Equal original identity
        // sequences are still compared in full, so a collision never merges paths.
        let mut hasher = self.path_hash.build_hasher();
        for id in peers.clone() {
            if *id == self.local {
                return Err(Error::InvalidInput);
            }
            hasher.write(id);
        }
        let hash = hasher.finish();
        let first = self.path_index.get(&hash).copied();
        let mut candidate = first;
        while let Some(index) = candidate {
            let path = self.paths[usize::from(index.get() - 1)];
            if path.length == count
                && self.identities[path.start..path.start + path.length]
                    .iter()
                    .eq(peers.clone())
            {
                return Ok(());
            }
            candidate = path.same_hash;
        }
        reserve(&mut self.paths, 1, self.limits.records)?;
        reserve(&mut self.identities, count, self.limits.path_identities)?;
        if first.is_none() {
            self.path_index
                .try_reserve(1)
                .map_err(|_| Error::Capacity)?;
        }
        // All fallible insertions precede path/count admission. A failed
        // capture can retain newly known peers, as before, but no phantom path.
        for id in peers.clone() {
            self.peer(*id)?;
        }
        // Paths have one-based indexes. Zero marks peers not counted yet.
        let marker = u16::try_from(self.paths.len() + 1)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(Error::Overflow)?;
        for id in peers.clone() {
            let index = *self.peer_index.get(id).ok_or(Error::StaleGeneration)?;
            let peer = &mut self.peers[index];
            if peer.last_counted_path != Some(marker) {
                // At most records <= 65535; each peer counts a path once even
                // if an explicit custom provider repeats that identity in it.
                peer.paths += 1;
                peer.last_counted_path = Some(marker);
            }
        }
        let start = self.identities.len();
        self.identities.extend(peers.copied());
        self.paths.push(Path {
            start,
            length: count,
            same_hash: first,
            output_offset: 0,
        });
        let _previous = self.path_index.insert(hash, marker);
        Ok(())
    }
    /// Observe one actual non-retired endpoint connection to this peer.
    pub fn connection(&mut self, id: [u8; 32]) -> Result<(), Error> {
        let i = self.peer(id)?;
        self.peers[i].count_connection()
    }

    #[cfg(feature = "peer-engine")]
    pub(super) fn tunnel_connection(&mut self, id: [u8; 32]) -> Result<(), Error> {
        if let Some(&index) = self.peer_index.get(&id)
            && self.peers[index].tunnel
        {
            self.peers[index].count_connection()?;
        }
        Ok(())
    }
    /// Observe one actual retained tunnel and its exact current channel count
    /// and official diagnostic encryption-state mapping. cstate stays the C
    /// producer's informational zero; no connected/delivery proof is implied.
    pub fn tunnel(
        &mut self,
        id: [u8; 32],
        channels: u32,
        encryption_state: u16,
    ) -> Result<(), Error> {
        let i = self.peer(id)?;
        let p = &mut self.peers[i];
        if p.tunnel {
            return Err(Error::Conflict);
        }
        p.tunnel = true;
        p.channels = channels;
        p.encryption = encryption_state;
        Ok(())
    }
    /// Freeze the complete actual capture into official record bytes plus its
    /// matching END. Failure returns no usable snapshot and emits no partial END.
    pub fn snapshot(mut self, kind: Kind) -> Result<Snapshot, Error> {
        // Admission indexes are no longer needed, so they do not overlap the
        // growing frozen wire snapshot. Only the consumed capture is sorted.
        drop(self.peer_index);
        drop(self.path_index);
        if matches!(kind, Kind::Peers | Kind::Tunnels) {
            self.peers.sort_unstable_by_key(|peer| peer.id);
        }
        let mut snapshot = Snapshot {
            kind,
            wire: SnapshotWire::Rows {
                bytes: Vec::new(),
                records: 0,
            },
        };
        match kind {
            Kind::Peers => {
                for peer in &self.peers {
                    snapshot.append(
                        Response::PeerInfo {
                            paths: peer.paths,
                            tunnel: if peer.tunnel { 1 } else { 0 },
                            // The pinned C service leaves this diagnostic unset.
                            best_path_length: 0,
                            peer: peer.id,
                        },
                        self.limits,
                    )?;
                }
            }
            Kind::Tunnels => {
                for peer in self.peers.iter().filter(|p| p.tunnel) {
                    snapshot.append(
                        Response::TunnelInfo {
                            channels: peer.channels,
                            peer: peer.id,
                            connections: peer.connections,
                            encryption_state: peer.encryption,
                            connection_state: 0,
                        },
                        self.limits,
                    )?;
                }
            }
            Kind::Paths(peer) => {
                for path in &mut self.paths {
                    let peers = &self.identities[path.start..path.start + path.length];
                    if let Some(offset) = peers.iter().position(|id| *id == peer) {
                        path.output_offset = u32::try_from(offset).map_err(|_| Error::Overflow)?;
                    }
                }
                self.paths.retain(|path| path.output_offset != 0);
                // C visits the indirect offset buckets in ascending order.
                // Keep provider order inside a bucket without a second table.
                self.paths
                    .sort_unstable_by_key(|path| (path.output_offset, path.start));
                for path in &self.paths {
                    let peers = &self.identities[path.start..path.start + path.length];
                    snapshot.append(
                        Response::PathInfo {
                            offset: path.output_offset,
                            peers: PeerIdentities::new(peers),
                        },
                        self.limits,
                    )?;
                }
            }
        }
        snapshot.append(kind.end(), self.limits)?;
        Ok(snapshot)
    }
}
/// Complete immutable owned wire snapshot. There is no raw constructor or
/// empty-success default. It is created only by a completed provider capture.
pub struct Snapshot {
    kind: Kind,
    wire: SnapshotWire,
}

enum SnapshotWire {
    Rows { bytes: Vec<u8>, records: usize },
    NoRemotePeers([u8; HEADER_LEN]),
}
impl Snapshot {
    /// Capture a composition whose peer domain has no remote owners by design.
    /// This represents an empty known view for the selected query. A failed or
    /// disconnected provider must preserve its original failure instead.
    pub fn no_remote_peers(kind: Kind) -> Result<Self, Error> {
        let mut end = [0; HEADER_LEN];
        kind.end().encode(&mut end)?;
        Ok(Self {
            kind,
            wire: SnapshotWire::NoRemotePeers(end),
        })
    }

    fn append(&mut self, response: Response<'_>, limits: Limits) -> Result<(), Error> {
        let SnapshotWire::Rows { bytes, records } = &mut self.wire else {
            return Err(Error::Conflict);
        };
        if *records >= limits.records {
            return Err(Error::Capacity);
        }
        let len = response.encoded_len()?;
        let old = bytes.len();
        let end = old.checked_add(len).ok_or(Error::Overflow)?;
        if end > limits.snapshot_bytes {
            return Err(Error::Capacity);
        }
        if end > bytes.capacity() {
            // Amortized growth stays inside the explicit frozen-byte budget;
            // large peer lists do not copy the whole prefix for every record.
            let target = bytes
                .capacity()
                .saturating_mul(2)
                .max(end)
                .min(limits.snapshot_bytes);
            bytes
                .try_reserve_exact(target - old)
                .map_err(|_| Error::Capacity)?;
        }
        bytes.resize(end, 0);
        response.encode(&mut bytes[old..end])?;
        *records += 1;
        Ok(())
    }
    /// Exact original query kind represented by these complete bytes.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }
    /// Number of frozen official frames, including the one matching END.
    #[must_use]
    pub const fn records(&self) -> usize {
        match &self.wire {
            SnapshotWire::Rows { records, .. } => *records,
            SnapshotWire::NoRemotePeers(_) => 1,
        }
    }
    /// Total explicitly bounded captured wire bytes.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.wire_bytes().len()
    }
    pub(super) fn retained_bytes(&self) -> usize {
        match &self.wire {
            SnapshotWire::Rows { bytes, .. } => bytes.capacity(),
            SnapshotWire::NoRemotePeers(end) => end.len(),
        }
    }
    fn wire_bytes(&self) -> &[u8] {
        match &self.wire {
            SnapshotWire::Rows { bytes, .. } => bytes,
            SnapshotWire::NoRemotePeers(end) => end,
        }
    }
    pub(super) fn frame(&self, cursor: usize) -> Result<&[u8], Error> {
        let remaining = self
            .wire_bytes()
            .get(cursor..)
            .ok_or(Error::StaleGeneration)?;
        let len = MessageHeader::decode(remaining)?.size();
        remaining.get(..len).ok_or(Error::Truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_peer_domain_encodes_only_its_matching_end() -> Result<(), Error> {
        for (kind, expected) in [
            (Kind::Peers, Response::PeersEnd),
            (Kind::Tunnels, Response::TunnelsEnd),
            (Kind::Paths([1; 32]), Response::PathsEnd),
        ] {
            let snapshot = Snapshot::no_remote_peers(kind)?;
            assert_eq!(snapshot.kind(), kind);
            assert_eq!(snapshot.records(), 1);
            assert_eq!(snapshot.bytes(), HEADER_LEN);
            assert_eq!(Response::decode(snapshot.frame(0)?)?, expected);
            assert!(snapshot.frame(HEADER_LEN).is_err());
        }
        Ok(())
    }

    #[test]
    fn peer_list_counts_distinct_paths_and_matches_c_best_path_field() -> Result<(), Error> {
        let first = [1; 32];
        let second = [2; 32];
        let third = [3; 32];
        let unknown = [4; 32];
        let mut directory = Directory::new([0; 32], Limits::default())?;
        directory.path(&[first, second, third])?;
        directory.path(&[second])?;
        directory.path(&[first, third, second])?;
        directory.path(&[first, third, second])?;
        directory.known_peer(unknown)?;

        let snapshot = directory.snapshot(Kind::Peers)?;
        let mut cursor = 0;
        for (peer, paths) in [(first, 2), (second, 3), (third, 2), (unknown, 0)] {
            let frame = snapshot.frame(cursor)?;
            assert_eq!(
                Response::decode(frame)?,
                Response::PeerInfo {
                    paths,
                    tunnel: 0,
                    best_path_length: 0,
                    peer
                },
            );
            cursor += frame.len();
        }
        assert_eq!(
            Response::decode(snapshot.frame(cursor)?)?,
            Response::PeersEnd
        );
        Ok(())
    }

    #[test]
    fn reversed_path_shares_order_deduplication_and_storage_budget() -> Result<(), Error> {
        let near = [1; 32];
        let queried = [2; 32];
        let far = [3; 32];
        let alternate = [4; 32];
        let mut directory = Directory::new(
            [0; 32],
            Limits {
                path_identities: 8,
                ..Limits::default()
            },
        )?;
        directory.path(&[near, far, queried])?;
        directory.path_reversed(&[far, queried, near])?;
        directory.path(&[near, queried, far])?;
        directory.path(&[alternate, queried])?;
        assert_eq!(
            directory.path_reversed(&[queried, far]),
            Err(Error::Capacity)
        );

        let snapshot = directory.snapshot(Kind::Paths(queried))?;
        let mut cursor = 0;
        for (offset, peers) in [
            (1, [near, queried, far].as_slice()),
            (1, &[alternate, queried]),
            (2, &[near, far, queried]),
        ] {
            let frame = snapshot.frame(cursor)?;
            assert_eq!(
                Response::decode(frame)?,
                Response::PathInfo {
                    offset,
                    peers: PeerIdentities::new(peers),
                },
            );
            cursor += frame.len();
        }
        assert_eq!(
            Response::decode(snapshot.frame(cursor)?)?,
            Response::PathsEnd
        );
        assert_eq!(snapshot.records(), 4);
        Ok(())
    }
}
