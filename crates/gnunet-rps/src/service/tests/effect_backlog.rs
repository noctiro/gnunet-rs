use super::*;

#[test]
fn retirement_visits_skip_ordinary_work_without_admitting_close_effects() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut random = Entropy(29);
    let mut rank = TestRank(false);
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        Config::default(),
        Limits::default(),
        0,
        &mut random,
    )?;
    let main = service.main_group();
    let main_client = service.attach_client()?;
    let sub_client = service.attach_client()?;
    service.client_request(
        sub_client,
        ClientRequest::SubStart {
            reserved: [0; 4],
            round_interval: gnunet_wire::official::RelativeTime::from_micros(30_000_000),
            group: [4; 64],
        },
        0,
        &mut random,
        &mut rank,
    )?;
    let subgroup = service.client_group(sub_client)?;
    let peer = [3; 32];
    service.discover(main, peer, 0, &mut random, &mut rank)?;
    written(&mut service)?;
    let mut cursor = RetirementCursor::default();
    service.visit_retirements(&mut cursor, |_| Err(Error::Conflict))?;

    service.client_request(
        main_client,
        ClientRequest::ViewRequest { updates: 1 },
        0,
        &mut random,
        &mut rank,
    )?;
    let ordinary = service.effect().ok_or(Error::NotFound)?.id;
    service.round(main, 30_000_000, &mut random, &mut rank)?;
    service.detach_client(sub_client)?;
    let expected = [
        Retirement::Peer { group: main, peer },
        Retirement::Group(subgroup),
    ];
    let mut seen = Vec::new();
    let fail = service.visit_retirements(&mut cursor, |retirement| {
        seen.push(retirement);
        if seen.len() == expected.len() {
            return Err(Error::Io);
        }
        Ok(())
    });
    assert_eq!(fail, Err(Error::Io));
    assert!(expected.iter().all(|entry| seen.contains(entry)));
    seen.clear();
    service.visit_retirements(&mut cursor, |retirement| {
        seen.push(retirement);
        Ok::<(), Error>(())
    })?;
    assert_eq!(seen.len(), expected.len());
    assert!(expected.iter().all(|entry| seen.contains(entry)));
    service.visit_retirements(&mut cursor, |_| Err(Error::Conflict))?;

    assert_eq!(service.effect().ok_or(Error::NotFound)?.id, ordinary);
    service.admit_effect(ordinary)?;
    service.complete_effect(ordinary, Completion::Written)?;
    let close = service.effect().ok_or(Error::NotFound)?;
    assert!(matches!(close.action, Action::ClosePeer { .. }));
    assert_eq!(
        service.complete_effect(close.id, Completion::Written).err(),
        Some(Error::NotReady)
    );
    written(&mut service)?;
    assert!(!service.peer_closing(main, peer));
    assert_eq!(service.group_hash(subgroup), Err(Error::StaleGeneration));
    Ok(())
}

#[test]
fn cancelled_slots_can_be_reused_without_changing_fifo_or_original_receipts() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut foreign_brand = Instance::new();
    let mut random = Entropy(0);
    let mut rank = TestRank(false);
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        Config::default(),
        Limits::default(),
        0,
        &mut random,
    )?;
    let foreign = Service::new(
        &mut foreign_brand,
        [1; 32],
        [2; 64],
        Config::default(),
        Limits::default(),
        0,
        &mut random,
    )?;
    let other_port = foreign.effect().ok_or(Error::NotFound)?.id;
    assert_eq!(
        service.admit_effect(other_port),
        Err(Error::StaleGeneration)
    );
    written(&mut service)?;

    let group = service.main_group();
    let [first, second, third] = [[3; 32], [4; 32], [5; 32]];
    service.discover(group, first, 0, &mut random, &mut rank)?;
    let original = service.effect().ok_or(Error::NotFound)?.id;
    service.admit_effect(original)?;
    assert_eq!(service.admit_effect(original), Err(Error::Replay));
    assert_eq!(
        service.reject_effect(original, Error::Io).err(),
        Some(Error::Conflict)
    );
    let cancelled = service.effect().ok_or(Error::NotFound)?.id;
    service.discover(group, second, 1, &mut random, &mut rank)?;
    service.peer_lost(group, first)?;
    service.discover(group, third, 2, &mut random, &mut rank)?;
    assert_eq!(service.pending_effects(), 7);
    assert_eq!(service.admit_effect(cancelled), Err(Error::StaleGeneration));

    let mut receipts = Vec::new();
    for expected in [second, third] {
        let connect = service.effect().ok_or(Error::NotFound)?;
        assert!(matches!(connect.action, Action::Connect { peer, .. } if peer == expected));
        let id = connect.id;
        assert_eq!(
            service.complete_effect(id, Completion::Written).err(),
            Some(Error::NotReady)
        );
        service.admit_effect(id)?;
        receipts.push(id);
        for message in [PeerMessage::CheckLive, PeerMessage::PullRequest] {
            let send = service.effect().ok_or(Error::NotFound)?;
            assert!(
                matches!(&send.action, Action::PeerSend { peer, message: body, .. }
                if *peer == expected && core::mem::discriminant(&body.as_wire()) == core::mem::discriminant(&message))
            );
            let id = send.id;
            service.admit_effect(id)?;
            receipts.push(id);
        }
    }
    assert!(receipts.iter().any(|id| id.slot == cancelled.slot));
    assert!(service.effect().is_none());
    for i in [3, 0, 4, 1, 5, 2] {
        let id = receipts[i];
        assert_eq!(
            service.complete_effect(id, Completion::Written)?.effect.id,
            id
        );
        assert_eq!(service.admit_effect(id), Err(Error::StaleGeneration));
    }
    let terminal = service.complete_effect(original, Completion::Lost(Error::Io))?;
    assert!(matches!(terminal.effect.action, Action::Connect { peer, .. } if peer == first));
    assert_eq!(service.pending_effects(), 0);
    Ok(())
}

#[test]
fn snapshots_remain_charged_after_admission_until_completion() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut random = Entropy(0);
    let mut rank = TestRank(false);
    let mut service = Service::new(
        &mut brand,
        [1; 32],
        [2; 64],
        Config::default(),
        Limits::default(),
        0,
        &mut random,
    )?;
    let group = service.main_group();
    let peer = [3; 32];
    written(&mut service)?;
    service.discover(group, peer, 1, &mut random, &mut rank)?;
    written(&mut service)?;
    service.peer_connected(group, peer, 2, &mut random, &mut rank)?;
    let client = service.attach_client()?;
    let base = service.retained_bytes()?;
    let request = ClientRequest::ViewRequest { updates: 1 };

    service.client_request(client, request, 2, &mut random, &mut rank)?;
    let original = service.effect().ok_or(Error::NotFound)?;
    let id = original.id;
    let snapshot_bytes = original.action.payload_bytes();
    assert!(snapshot_bytes >= size_of::<Peer>());
    assert_eq!(service.retained_bytes()?, base + snapshot_bytes);
    service.admit_effect(id)?;
    service.client_request(client, request, 2, &mut random, &mut rank)?;
    assert_eq!(service.retained_bytes()?, base + 2 * snapshot_bytes);

    service.client_request(client, ClientRequest::ViewCancel, 2, &mut random, &mut rank)?;
    assert!(service.effect().is_none());
    assert_eq!(service.retained_bytes()?, base + snapshot_bytes);
    let terminal = service.complete_effect(id, Completion::Written)?;
    assert_eq!(service.retained_bytes()?, base);
    assert!(matches!(terminal.effect.action, Action::ClientView { peers, .. } if peers == [peer]));
    Ok(())
}

#[test]
fn close_index_reservation_is_atomic_and_survives_admission() -> Result<(), Error> {
    let mut brand = Instance::new();
    let mut other_brand = Instance::new();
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
        Limits::default(),
        0,
        &mut random,
    )?;
    let other = Service::new(
        &mut other_brand,
        [1; 32],
        [2; 64],
        config,
        Limits::default(),
        0,
        &mut random,
    )?;
    let group = service.main_group();
    let peer = [3; 32];
    written(&mut service)?;
    service.discover(group, peer, 0, &mut random, &mut rank)?;
    written(&mut service)?;

    let base = service.retained_bytes()?;
    service.limits.retained_bytes = base + size_of::<Slot>();
    assert_eq!(
        service.round_due(10, &mut random, &mut rank),
        Err(Error::Capacity)
    );
    assert_eq!(service.retained_bytes()?, base);
    assert_eq!(service.next_deadline(), Some(10));
    assert!(!service.peer_closing(group, peer));

    service.limits.retained_bytes += size_of::<EffectSlot>();
    service.round_due(10, &mut random, &mut rank)?;
    let close = service.effect().ok_or(Error::NotFound)?.id;
    assert!(service.peer_closing(group, peer));
    assert!(!service.peer_closing(other.main_group(), peer));
    service.admit_effect(close)?;
    assert!(service.peer_closing(group, peer));
    assert_eq!(
        service.discover(group, peer, 10, &mut random, &mut rank),
        Err(Error::WouldBlock)
    );
    let terminal = service.complete_effect(close, Completion::Written)?;
    assert!(
        matches!(terminal.effect.action, Action::ClosePeer { peer: closed, .. } if closed == peer)
    );
    assert!(!service.peer_closing(group, peer));
    Ok(())
}
