//! Capture only the route and tunnel facts needed for the selected query.

use super::{Directory, Kind, Snapshot};
use gnunet_cadet::connection::{Book, Phase};
use gnunet_types::Error;

pub(crate) struct Tunnel {
    pub(crate) peer: [u8; 32],
    pub(crate) channels: usize,
    pub(crate) encryption: u16,
}

pub(crate) fn snapshot<const P: usize>(
    book: &Book<'_, '_, '_, P>,
    mut directory: Directory,
    kind: Kind,
    tunnels: impl IntoIterator<Item = Tunnel>,
) -> Result<Snapshot, Error> {
    if kind == Kind::Peers {
        for peer in book.known_neighbors() {
            directory.path(&[peer])?;
        }
    }
    if !matches!(kind, Kind::Paths(_)) {
        for tunnel in tunnels {
            directory.tunnel(
                tunnel.peer,
                u32::try_from(tunnel.channels).map_err(|_| Error::Overflow)?,
                tunnel.encryption,
            )?;
        }
    }
    for route in book.retained_routes() {
        let info = book.route_info(route)?;
        if info.phase == Phase::Retired {
            continue;
        }
        let requested = match kind {
            Kind::Tunnels => {
                if let Some(peer) = info.expected_peer {
                    directory.tunnel_connection(peer)?;
                }
                continue;
            }
            Kind::Peers => None,
            Kind::Paths(peer) => Some(peer),
        };
        let (origin, local_and_destination) = book.route_peers(route)?.split_at(info.position);
        let destination = &local_and_destination[1..];
        if !origin.is_empty()
            && requested.is_none_or(|peer| origin.iter().rev().skip(1).any(|id| *id == peer))
        {
            directory.path_reversed(origin)?;
        }
        if !destination.is_empty()
            && requested.is_none_or(|peer| destination.iter().skip(1).any(|id| *id == peer))
        {
            directory.path(destination)?;
        }
    }
    directory.snapshot(kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::Limits;
    use gnunet_cadet::connection::{
        Authentication, BookStorage, FrameSlot, Instance, NeighborSlot, OriginSlot, RouteSlot,
        RouteStorage,
    };
    use gnunet_types::MonoInstant;
    use gnunet_wire::official::{
        cadet::{PeerIdentities, Response},
        cadet_peer::PathPeers,
    };

    #[test]
    fn each_query_uses_only_its_relevant_routes() -> Result<(), Error> {
        let local = [1; 32];
        let relay = [2; 32];
        let remote = [3; 32];
        let unrelated = [4; 32];
        let now = MonoInstant(0);
        let mut domain = Instance::new();
        let mut neighbors = [NeighborSlot::new(); 2];
        let mut routes = [RouteSlot::<3>::new(); 2];
        let mut cids = [0; 2];
        let mut endpoints = [0; 2];
        let mut route_work = [Default::default(); 2];
        let mut origins = [OriginSlot::new(); 1];
        let mut frame_bytes = [[0; 256]; 2];
        let mut frames = frame_bytes.each_mut().map(|bytes| FrameSlot::new(bytes));
        let mut book = Book::new(
            &mut domain,
            local,
            BookStorage {
                neighbors: &mut neighbors,
                routes: RouteStorage::new(&mut routes, &mut cids, &mut endpoints, &mut route_work)?,
                origins: &mut origins,
                frames: &mut frames,
            },
            now,
            gnunet_cadet::connection::Limits::default(),
        )?;
        for peer in [relay, unrelated] {
            let neighbor = book.neighbor_up(peer)?;
            book.neighbor_ready(neighbor, true)?;
        }
        book.open(
            PathPeers::new(&[local, relay, remote]),
            [5; 32],
            Authentication::Unsigned,
            now,
        )?;
        book.open(
            PathPeers::new(&[local, unrelated]),
            [6; 32],
            Authentication::Unsigned,
            now,
        )?;

        let limits = Limits {
            records: 2,
            path_identities: 2,
            ..Limits::default()
        };
        let directory = || Directory::new(local, limits);
        let tunnels = snapshot(
            &book,
            directory()?,
            Kind::Tunnels,
            [Tunnel {
                peer: remote,
                channels: 3,
                encryption: 1,
            }],
        )?;
        assert_eq!(tunnels.records(), 2);
        assert_eq!(
            Response::decode(tunnels.frame(0)?)?,
            Response::TunnelInfo {
                peer: remote,
                channels: 3,
                connections: 1,
                encryption_state: 1,
                connection_state: 0,
            }
        );
        assert!(matches!(
            snapshot(&book, directory()?, Kind::Peers, []),
            Err(Error::Capacity)
        ));

        let paths = snapshot(&book, directory()?, Kind::Paths(remote), [])?;
        assert_eq!(paths.records(), 2);
        assert_eq!(
            Response::decode(paths.frame(0)?)?,
            Response::PathInfo {
                offset: 1,
                peers: PeerIdentities::new(&[relay, remote]),
            }
        );
        let direct = snapshot(&book, directory()?, Kind::Paths(relay), [])?;
        assert_eq!(Response::decode(direct.frame(0)?)?, Response::PathsEnd);
        Ok(())
    }
}
