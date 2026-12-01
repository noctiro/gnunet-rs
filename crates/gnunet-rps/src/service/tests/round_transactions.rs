use super::*;

struct FailRankAfter(usize);

impl Rank for FailRankAfter {
    fn rank(&mut self, key: &[u8; 64], peer: &Peer) -> Result<[u8; 64], Error> {
        self.0 = self.0.checked_sub(1).ok_or(Error::Io)?;
        TestRank(false).rank(key, peer)
    }
}

struct KeysOnly;

impl Random for KeysOnly {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.len() != 64 {
            return Err(Error::Entropy);
        }
        bytes.fill(71);
        Ok(())
    }
}

#[test]
fn mixed_round_can_retry_after_ranking_fails_after_one_complete_observation() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut random = Entropy(0);
    let mut rank = TestRank(false);
    let config = Config {
        round_interval: 100,
        probe_timeout: 10,
        ..Config::default()
    };
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        config,
        Limits {
            peers_per_group: 6,
            ..Limits::default()
        },
        0,
        &mut random,
    )?;
    let group = service.main_group();
    for byte in [3, 4, 5] {
        let peer = [byte; 32];
        service.peer_connected(group, peer, 0, &mut random, &mut rank)?;
        service.discover(group, peer, 0, &mut random, &mut rank)?;
    }
    let history = [3; 32];
    service.peer_lost(group, history)?;
    let hint = [9; 32];
    service.peer_connected(group, hint, 0, &mut random, &mut rank)?;
    let sender = [6; 32];
    service.discover(group, sender, 0, &mut random, &mut rank)?;
    written(&mut service)?;
    service.peer_message(
        group,
        sender,
        PeerMessage::PullReply { peers: &[hint] },
        1,
        &mut random,
        &mut rank,
    )?;
    let push = [2; 32];
    service.peer_message(group, push, PeerMessage::Push, 1, &mut random, &mut rank)?;

    let due = service.groups[0].next_round;
    let closing = [8; 32];
    service.discover(
        group,
        closing,
        due - config.probe_timeout,
        &mut random,
        &mut rank,
    )?;
    service.peer_connected(group, closing, due - 1, &mut random, &mut rank)?;
    let receipt = service
        .effects
        .iter()
        .find_map(|effect| match effect.action {
            Action::PeerSend {
                peer,
                message: PeerOutput::PullRequest,
                ..
            } if peer == closing => Some(effect.id),
            _ => None,
        })
        .ok_or(Error::NotFound)?;
    service.admit_effect(receipt)?;
    let retained = service.retained_bytes()?;
    let original = service
        .effects
        .iter()
        .map(|effect| effect.id)
        .collect::<Vec<_>>();
    let view = service.groups[0].view.clone();
    let reused_slot = service.groups[0].peers.find(&closing);
    assert_eq!(service.groups[0].peers.len(), 6);

    assert_eq!(
        service.round_due(due, &mut random, &mut FailRankAfter(config.sampler_size)),
        Err(Error::Io),
    );
    assert_eq!(service.next_deadline(), Some(due));
    assert_eq!(service.retained_bytes()?, retained);
    assert_eq!(service.groups[0].view, view);
    assert_eq!(
        service.groups[0].sampler.sample(&mut Entropy(9))?,
        Some([3; 32])
    );
    assert_eq!(
        service
            .effects
            .iter()
            .map(|effect| effect.id)
            .collect::<Vec<_>>(),
        original
    );
    assert!(service.groups[0].peers.get(&closing).is_some());
    assert!(service.groups[0].peers.get(&history).is_none());

    service.round_due(due, &mut random, &mut rank)?;
    assert!(service.groups[0].peers.get(&closing).is_none());
    assert_eq!(service.groups[0].peers.find(&history), reused_slot);
    assert_eq!(service.groups[0].view, [push, hint]);
    assert_eq!(
        service.groups[0].sampler.sample(&mut Entropy(9))?,
        Some(push)
    );
    assert!(matches!(
        service.effect().map(|effect| &effect.action),
        Some(Action::ClosePeer { peer, .. }) if *peer == closing
    ));
    assert_eq!(
        service
            .complete_effect(receipt, Completion::Written)?
            .effect
            .id,
        receipt
    );
    Ok(())
}

#[test]
fn idle_round_and_unchanged_targets_need_no_spare_group_storage() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut random = Entropy(3);
    let mut rank = TestRank(false);
    let config = Config::default();
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        config,
        Limits::default(),
        0,
        &mut random,
    )?;
    written(&mut service)?;
    let group = service.main_group();
    for value in 0..64 {
        let mut peer = [2; 32];
        peer[0] = value;
        service.peer_connected(group, peer, 0, &mut random, &mut rank)?;
    }
    let retained = service.retained_bytes()?;
    service.limits.retained_bytes = retained;
    service.resize(
        group,
        config.view_size,
        config.sampler_size,
        1,
        &mut KeysOnly,
    )?;
    let due = service.next_deadline().ok_or(Error::NotFound)?;
    service.round_due(due, &mut random, &mut rank)?;
    assert_eq!(service.retained_bytes()?, retained);
    assert_eq!(service.groups[0].peers.len(), 64);
    assert_eq!(service.pending_effects(), 0);
    assert!(service.next_deadline().is_some_and(|next| next > due));
    Ok(())
}

#[test]
fn resize_publishes_new_keys_and_view_together_after_randomness_succeeds() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut random = Entropy(6);
    let mut rank = TestRank(false);
    let config = Config {
        sampler_size: 2,
        probe_timeout: 10,
        ..Config::default()
    };
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        config,
        Limits::default(),
        0,
        &mut random,
    )?;
    let group = service.main_group();
    for byte in [3, 4, 5] {
        let peer = [byte; 32];
        service.peer_connected(group, peer, 0, &mut random, &mut rank)?;
        service.discover(group, peer, 0, &mut random, &mut rank)?;
    }
    let client = service.attach_client()?;
    service.client_request(
        client,
        ClientRequest::ViewRequest { updates: 0 },
        0,
        &mut random,
        &mut rank,
    )?;
    service.discover(group, [6; 32], 0, &mut random, &mut rank)?;
    written(&mut service)?;
    let retained = service.retained_bytes()?;
    let original = service.groups[0].view.clone();

    assert_eq!(
        service.resize(group, 1, 4, 1, &mut KeysOnly),
        Err(Error::Entropy)
    );
    assert_eq!(service.groups[0].view, original);
    assert_eq!(service.groups[0].sampler.len(), 2);
    assert_eq!(service.retained_bytes()?, retained);
    assert_eq!(service.pending_effects(), 0);
    assert_eq!(service.next_deadline(), Some(10));

    service.resize(group, 1, 4, 1, &mut random)?;
    let state = &service.groups[0];
    assert_eq!(state.sampler.len(), 4);
    assert_eq!(state.view.len(), 1);
    assert!(original.contains(&state.view[0]));
    assert!(matches!(
        service.effect().map(|effect| &effect.action),
        Some(Action::ClientView { client: recipient, peers, .. }) if *recipient == client && *peers == state.view
    ));
    assert_eq!(service.next_deadline(), Some(10));
    Ok(())
}
