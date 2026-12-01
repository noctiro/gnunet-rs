#![expect(
    clippy::panic_in_result_fn,
    reason = "Fallible session setup precedes checks of original peer work ordering"
)]

use super::*;
use crate::{CONTROL_FRAME_BYTES, CryptoEvent, Identity, Random, WordOrder};
use gnunet_core::wire::{ACK, is_initiator};
use gnunet_wire::official::core::ClassOrder;

fn ready_identities() -> Result<(Identity, [Identity; 2]), Error> {
    let local = Identity::from_seed([92; 32]);
    let remote = {
        let mut ready = (1..=16)
            .map(|seed| Identity::from_seed([seed; 32]))
            .filter(|peer| {
                is_initiator(
                    local.public_key().as_bytes(),
                    peer.public_key().as_bytes(),
                    WordOrder::Little,
                )
            });
        [
            ready.next().ok_or(Error::NotReady)?,
            ready.next().ok_or(Error::NotReady)?,
        ]
    };
    Ok((local, remote))
}

fn add_ready_peer<'a>(
    peers: &mut Peers<'a>,
    applications: &mut Applications,
    local: &'a Identity,
    remote: &Identity,
) -> Result<PeerId, Error> {
    let key = remote.public_key();
    let id = PeerId(*key.as_bytes());
    peers.insert(
        id,
        Peer::new(PeerSession::new(local, key, WordOrder::Little, b"")?),
        applications,
    )?;
    Ok(id)
}

fn apps(identity: &Identity, limits: Limits) -> Applications {
    Applications::new(
        PeerId(*identity.public_key().as_bytes()),
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        limits,
    )
}

#[test]
fn a_due_pass_keeps_peer_order_even_when_deadline_order_differs() -> Result<(), Error> {
    let (local, [a, b]) = ready_identities()?;
    let limits = Limits::default();
    let mut peers = Peers::new(limits);
    let mut applications = apps(&local, limits);
    let mut ids = [
        add_ready_peer(&mut peers, &mut applications, &local, &a)?,
        add_ready_peer(&mut peers, &mut applications, &local, &b)?,
    ];
    ids.sort_unstable();
    let [first, second] = ids;
    assert_eq!(peers.next_wake(), Some(0));

    let mut output = [0; CONTROL_FRAME_BYTES];
    peers.run(Pass::Due(100), &mut applications, |id, peer, _| {
        let now = if id == first { 100 } else { 10 };
        assert!(matches!(
            peer.session.tick(now, &mut Random, &mut output)?,
            CryptoEvent::Send(_)
        ));
        Ok::<_, Error>(true)
    })?;
    let late = peers[&first].session.next_deadline();
    let early = peers[&second].session.next_deadline();
    assert!(early < late);
    assert_eq!(peers.next_wake(), Some(early));
    assert!(
        !peers.run(Pass::Due(early - 1), &mut applications, |_, _, _| Err(
            Error::Conflict
        ))?
    );

    // Leave the original deadlines armed to verify one visit per pass.
    let mut visited = Vec::new();
    peers.run(Pass::Due(late), &mut applications, |id, _, _| {
        visited.push(id);
        Ok::<_, Error>(true)
    })?;
    assert_eq!(visited, ids);
    drop(peers.remove(&second, &mut applications));
    assert_eq!(peers.next_wake(), Some(late));
    Ok(())
}

#[test]
fn full_control_queue_suspends_wakes_until_the_original_peer_can_send() -> Result<(), Error> {
    let (local, [a, _]) = ready_identities()?;
    let limits = Limits {
        max_pending_frames: 1,
        ..Limits::default()
    };
    let mut peers = Peers::new(limits);
    let mut applications = apps(&local, limits);
    let id = add_ready_peer(&mut peers, &mut applications, &local, &a)?;
    {
        let mut peer = peers.edit(&id, &mut applications).ok_or(Error::Stale)?;
        peer.credits = 0;
        while peer.can_generate() {
            peer.controls.push(id, &ACK)?;
        }
    }
    assert_eq!(peers.next_wake(), None);
    assert!(!peers.run(Pass::Control, &mut applications, |_, _, _| Err(
        Error::Conflict
    ))?);
    peers
        .edit(&id, &mut applications)
        .ok_or(Error::Stale)?
        .credits = 1;
    assert_eq!(peers.next_wake(), None);

    let result = peers.run(Pass::Control, &mut applications, |seen, peer, _| {
        assert_eq!(seen, id);
        peer.controls.clear();
        Err(Error::Capacity)
    });
    assert_eq!(result, Err(Error::Capacity));
    assert_eq!(peers.next_wake(), Some(0));
    assert!(!peers.run(Pass::Control, &mut applications, |_, _, _| Err(
        Error::Conflict
    ))?);

    peers
        .edit(&id, &mut applications)
        .ok_or(Error::Stale)?
        .controls
        .push(id, &ACK)?;
    drop(peers.remove(&id, &mut applications));
    assert_eq!(peers.next_wake(), None);
    assert!(!peers.run(Pass::Control, &mut applications, |_, _, _| Err(
        Error::Conflict
    ))?);
    assert_eq!(
        add_ready_peer(&mut peers, &mut applications, &local, &a)?,
        id
    );
    assert_eq!(peers.next_wake(), Some(0));
    assert!(!peers.run(Pass::Control, &mut applications, |_, _, _| Err(
        Error::Conflict
    ))?);
    Ok(())
}
