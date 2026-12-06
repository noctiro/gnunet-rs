use super::*;
use crate::discovery::Bounds;
use gnunet_peerstore_client_host::{EndpointSource, Error, Filter, Instance};
use gnunet_wire::official::peerstore::TRANSPORT_URL_SUBSYSTEM;

fn client(instance: &mut Instance) -> Result<Client<'_>, Error> {
    Client::new(
        instance,
        EndpointSource::unix("unused-local-endpoint".into()),
        Default::default(),
    )
}

fn round<'id>(client: &mut Client<'id>) -> Result<Round<'id>, Error> {
    let operation = client.iterate(
        Filter {
            peer: None,
            subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
            key: None,
        },
        None,
    )?;
    Ok(Round {
        operation,
        bounds: Bounds {
            expires: 1,
            hard: Instant::now(),
        },
        initial: None,
        terminal: false,
        retiring: false,
        cancel_sent: false,
        retire_hard: None,
    })
}

fn admit(peers: &mut Peers<'_>, ready: &ReadySlots, peer: PeerId) -> Result<PackedSlot, Error> {
    match peers.desire(peer, Instant::now(), ready)? {
        Desire::Admitted(slot) => Ok(slot),
        Desire::Renewed(_) => Err(ProtocolError::Conflict.into()),
    }
}

#[test]
fn invalid_reverse_index_leaves_row_and_peer_index_unchanged() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut client = client(&mut instance)?;
    let original = round(&mut client)?;
    let replacement = round(&mut client)?;
    let mut peers = Peers::new(2)?;
    let ready = ReadySlots::new(3)?;
    let peer = PeerId([1; 32]);
    let other = PeerId([2; 32]);
    let slot = admit(&mut peers, &ready, peer)?;
    let other_slot = admit(&mut peers, &ready, other)?;
    peers.set_query(slot, Some(original))?;
    let reverse_entry = (original.operation.diagnostic(), other_slot);

    for reverse in [&[][..], &[reverse_entry][..]] {
        peers.queries.clear();
        peers.queries.extend_from_slice(reverse);
        for round in [None, Some(original), Some(replacement)] {
            assert_eq!(peers.set_query(slot, round), Err(ProtocolError::Stale));
        }
        assert_eq!(peers.remove(slot), Err(ProtocolError::Stale));
        assert_eq!(
            peers[slot].query.map(|round| round.operation),
            Some(original.operation)
        );
        assert_eq!(peers.find(&peer), Some(slot));
        assert_eq!(peers.find(&other), Some(other_slot));
        assert_eq!(peers.queries, reverse);
    }

    let mut closed = Vec::new();
    peers.clear(|row| closed.push(row.peer));
    assert_eq!(closed.len(), 2);
    assert!(closed.contains(&peer) && closed.contains(&other));
    assert!(peers.find(&peer).is_none());
    assert!(peers.query_at(0).is_none());
    assert_eq!(peers.iter().count(), 0);
    Ok(())
}

#[test]
fn replacement_and_removal_preserve_sorted_unique_queries() -> Result<(), Error> {
    let (mut instance, mut foreign_instance) = (Instance::new(), Instance::new());
    let mut foreign_client = client(&mut foreign_instance)?;
    let mut client = client(&mut instance)?;
    let foreign = round(&mut foreign_client)?;
    let first = round(&mut client)?;
    let second = round(&mut client)?;
    let third = round(&mut client)?;
    let mut peers = Peers::new(2)?;
    let ready = ReadySlots::new(3)?;
    let peer = PeerId([1; 32]);
    let first_slot = admit(&mut peers, &ready, peer)?;
    let second_slot = admit(&mut peers, &ready, PeerId([2; 32]))?;
    peers.set_query(first_slot, Some(first))?;
    assert_eq!(
        peers.set_query(second_slot, Some(foreign)),
        Err(ProtocolError::Conflict)
    );
    assert!(peers[second_slot].query.is_none());
    assert_eq!(peers.query_slot(foreign.operation), None);
    peers.set_query(second_slot, Some(second))?;
    assert_eq!(
        peers.set_query(first_slot, Some(second)),
        Err(ProtocolError::Conflict)
    );
    assert_eq!(peers.query_slot(first.operation), Some(first_slot));

    // Replacing the smallest key with the largest must account for removal
    // when inserting at the rank found in the original index.
    peers.set_query(first_slot, Some(third))?;
    assert_eq!(peers.query_slot(first.operation), None);
    assert_eq!(peers.query_at(0), Some(second_slot));
    assert_eq!(peers.query_at(1), Some(first_slot));
    assert_eq!(peers.query_slot(third.operation), Some(first_slot));

    peers.remove(first_slot)?;
    assert_eq!(peers.query_slot(third.operation), None);
    assert!(peers.get(first_slot).is_none());
    assert!(peers.find(&peer).is_none());
    assert_eq!(peers.query_slot(second.operation), Some(second_slot));
    Ok(())
}
