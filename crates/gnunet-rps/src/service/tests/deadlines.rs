use super::*;

fn fixture(
    brand: &mut Instance,
    effects: usize,
) -> Result<(Service<'_>, Entropy, TestRank), Error> {
    let mut random = Entropy(0);
    let mut service = Service::new(
        brand,
        [1; 32],
        [2; 64],
        Config {
            probe_timeout: 10,
            round_interval: 100,
            ..Config::default()
        },
        Limits {
            groups: 1,
            effects,
            ..Limits::default()
        },
        0,
        &mut random,
    )?;
    written(&mut service)?;
    Ok((service, random, TestRank(false)))
}

fn pull_from<'i>(service: &Service<'i>, peer: Peer) -> Result<EffectId<'i>, Error> {
    service
        .effects
        .iter()
        .rev()
        .find_map(|effect| match effect.action {
            Action::PeerSend {
                peer: recipient,
                message: PeerOutput::PullRequest,
                ..
            } if recipient == peer => Some(effect.id),
            _ => None,
        })
        .ok_or(Error::NotFound)
}

#[test]
fn pull_completion_and_qualification_cancel_only_their_own_deadlines() -> Result<(), Error> {
    let mut brand = Instance::new();
    let (mut service, mut random, mut rank) = fixture(&mut brand, 32)?;
    let group = service.main_group();
    let first = [3; 32];
    let second = [4; 32];
    service.discover(group, first, 1, &mut random, &mut rank)?;
    written(&mut service)?;
    service.peer_connected(group, first, 2, &mut random, &mut rank)?;
    service.discover(group, second, 3, &mut random, &mut rank)?;
    assert_eq!(service.next_deadline(), Some(11));

    service.peer_message(
        group,
        first,
        PeerMessage::PullReply { peers: &[] },
        4,
        &mut random,
        &mut rank,
    )?;
    assert_eq!(service.next_deadline(), Some(13));
    let pull = pull_from(&service, second)?;
    assert_eq!(
        service.reject_effect(pull, Error::Io)?.completion,
        Completion::Unsent(Error::Io)
    );
    assert_eq!(service.next_deadline(), Some(13));
    service.peer_connected(group, second, 5, &mut random, &mut rank)?;
    let round = service.groups[0].next_round;
    assert_eq!(service.next_deadline(), Some(round));

    written(&mut service)?;
    service.round_due(round, &mut random, &mut rank)?;
    assert_eq!(service.next_deadline(), Some(round + 10));
    written(&mut service)?;
    service.round_due(round + 10, &mut random, &mut rank)?;
    assert_eq!(
        service
            .effects
            .iter()
            .filter(|effect| matches!(effect.action, Action::ClosePeer { .. }))
            .count(),
        1
    );
    assert_eq!(service.next_deadline(), Some(service.groups[0].next_round));
    Ok(())
}

#[test]
fn reused_slots_keep_expiry_order_and_reject_an_old_pull_receipt() -> Result<(), Error> {
    let mut brand = Instance::new();
    let (mut service, mut random, mut rank) = fixture(&mut brand, 32)?;
    let group = service.main_group();
    let reused = [3; 32];
    let first = [4; 32];
    let later = [5; 32];
    service.discover(group, reused, 0, &mut random, &mut rank)?;
    let old_slot = service.groups[0].peers.find(&reused);
    assert!(old_slot.is_some());
    let original = pull_from(&service, reused)?;
    service.admit_effect(original)?;
    service.discover(group, first, 1, &mut random, &mut rank)?;
    service.peer_lost(group, reused)?;
    service.discover(group, reused, 1, &mut random, &mut rank)?;
    assert_eq!(service.groups[0].peers.find(&reused), old_slot);
    service.discover(group, later, 2, &mut random, &mut rank)?;
    assert_eq!(
        service
            .complete_effect(original, Completion::Written)?
            .effect
            .id,
        original
    );
    assert_eq!(
        service.peer_message(
            group,
            reused,
            PeerMessage::PullReply { peers: &[] },
            2,
            &mut random,
            &mut rank,
        ),
        Err(Error::Replay)
    );

    service.round_due(11, &mut random, &mut rank)?;
    assert_eq!(service.next_deadline(), Some(12));
    let mut actions = service.effects.iter().map(|effect| &effect.action);
    for _ in 0..PROBE_EFFECTS {
        assert!(matches!(
            actions.next(),
            Some(Action::Connect { peer, .. } | Action::PeerSend { peer, .. }) if *peer == later
        ));
    }
    for expected in [first, reused] {
        assert!(matches!(
            actions.next(),
            Some(Action::ClosePeer { peer, .. }) if *peer == expected
        ));
    }
    assert!(actions.next().is_none());
    Ok(())
}

#[test]
fn expiry_can_retry_without_losing_a_deadline_when_the_queue_is_full() -> Result<(), Error> {
    let mut brand = Instance::new();
    let (mut service, mut random, mut rank) = fixture(&mut brand, PROBE_EFFECTS)?;
    let group = service.main_group();
    let peer = [3; 32];
    service.discover(group, peer, 0, &mut random, &mut rank)?;
    let retained = service.retained_bytes()?;
    assert_eq!(
        service.round_due(10, &mut random, &mut rank),
        Err(Error::Capacity)
    );
    assert_eq!(service.retained_bytes()?, retained);
    assert_eq!(service.next_deadline(), Some(10));

    written(&mut service)?;
    service.round_due(10, &mut random, &mut rank)?;
    assert!(matches!(
        service.effect().map(|effect| &effect.action),
        Some(Action::ClosePeer { peer: closed, .. }) if *closed == peer
    ));
    assert_eq!(service.next_deadline(), Some(service.groups[0].next_round));
    Ok(())
}
