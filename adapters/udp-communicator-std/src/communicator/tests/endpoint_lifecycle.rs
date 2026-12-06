//! ACK order and current-source queue authority across real owner transitions.
use super::*;
use crate::communicator::liveness::LastActivity;

fn add_endpoint(
    owner: &mut Communicator<'_>,
    peer: PeerId,
    target: SocketAddr,
) -> Result<(Slot, u32), Box<dyn std::error::Error>> {
    let EndpointAdmission::New(plan) =
        owner.prepare_endpoint(peer, PeerTarget::new(target)?, 100, &mut |_| Ok(1))?
    else {
        return Err("expected a new endpoint".into());
    };
    owner.commit_endpoint(plan)?;
    let (slot, endpoint) = owner
        .endpoints
        .contact(peer, target, None)
        .ok_or(Error::Stale)?;
    Ok((slot, endpoint.queues().kx))
}

fn backchannel(peer: PeerId, grant: Ack) -> Result<Vec<u8>, Error> {
    let mut notification = frame(1220, 112)?;
    notification[8..40].copy_from_slice(&peer);
    grant.encode(&mut notification[40..])?;
    Ok(notification)
}

// The same fixture entropy lets several independent senders match the same
// ACK marker. These prepared packets stay inside the test.
struct FixtureEntropy(u64);

impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0 += 1;
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (self.0 * 71 + i as u64 * 13).to_le_bytes()[i % 8];
        }
        Ok(())
    }
}

fn stage_grant(
    owner: &mut Communicator<'_>,
    slot: Slot,
    local: &Identity,
    remote: &Identity,
) -> Result<Ack, Error> {
    let endpoint = owner.endpoints.get_mut(slot).ok_or(Error::Stale)?;
    let packet = endpoint
        .sender
        .initial(local, &[0, 4, 0, 0], 1, 100, &mut FixtureEntropy(1))?;
    let mut bytes = [0; 2048];
    let opened = handshake::open(remote, packet.bytes(), &mut bytes)?;
    Ok(Ack {
        allowed: 4,
        cmac: *opened.cmac().ok_or(Error::Stale)?,
    })
}

#[tokio::test(flavor = "current_thread")]
async fn due_retirement_keeps_the_next_alarm_and_lets_a_smaller_withdrawal_pass() -> Test {
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
    let (mut owner, _service) = owner_on_with_endpoints(&local, socket, 3).await?;
    let (boxed, _) = add_endpoint(&mut owner, peer, ([127, 0, 0, 1], 31000).into())?;
    let (initial, _) = add_endpoint(&mut owner, peer, ([127, 0, 0, 1], 31001).into())?;
    drain(&mut owner).await?;
    owner.ack = Some(AckWork {
        peer,
        ack: stage_grant(&mut owner, boxed, &local, &remote)?,
        cursor: 0,
        watermark: owner.endpoints.generation(),
        release_input: false,
    });
    check(matches!(owner.acknowledge(100)?, Some(Activity::Command)))?;
    check(
        owner
            .endpoints
            .get(boxed)
            .is_some_and(|e| e.queues().boxed.is_some()),
    )?;
    owner.advance_liveness(101)?;
    let EndpointAdmission::New(plan) = owner.prepare_endpoint(
        peer,
        PeerTarget::new(([127, 0, 0, 1], 31002).into())?,
        101,
        &mut |_| Ok(1),
    )?
    else {
        return Err("expected future endpoint".into());
    };
    owner.commit_endpoint(plan)?;
    owner.push(
        frozen(8, |out| transport::created([9; 4], true, out))?,
        Origin::Effect,
    )?;
    check(owner.effects.len() == 3)?;

    let due = owner.next_wakeup().ok_or(Error::NotReady)?;
    owner.advance_liveness(due)?;
    check(owner.next_wakeup() == Some(due + 1))?;
    check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
    check(owner.endpoints.get(initial).is_none())?;
    check(owner.endpoints.get(boxed).is_some_and(|e| e.is_retiring()))?;
    check(owner.maintenance()?.is_none() && owner.next_wakeup() == Some(due + 1))?;

    drain(&mut owner).await?;
    check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
    check(owner.endpoints.get(boxed).is_none() && owner.endpoints() == 1)?;
    owner.retire_transport()?;
    owner.advance_liveness(due + 1)?;
    check(matches!(owner.expire_detached()?, Some(Activity::Retired)))?;
    check(owner.endpoints() == 0 && owner.effects.is_empty() && owner.next_wakeup().is_none())
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_routes_preserve_a_shared_sockets_send_and_retire_after_source_loss() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local = Identity::from_seed([3; 32]);
        let first_peer = Identity::from_seed([5; 32]).peer();
        let sending_peer = Identity::from_seed([7; 32]).peer();
        let (mut owner, mut service) = owner(&local).await?;
        let target = ([127, 0, 0, 1], 31000).into();
        let (first, _) = add_endpoint(&mut owner, first_peer, target)?;
        let (sending, qid) = add_endpoint(&mut owner, sending_peer, target)?;
        drain(&mut owner).await?;

        let scratch = Scratch::new()?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        let mid = [7; 8];
        service
            .write_all(&send(sending_peer, qid, mid, &[0, 4, 0, 0])?)
            .await?;
        let reject = Cell::new(false);
        while owner.completions.is_empty() {
            poll_fn(|cx| {
                owner.poll_step(
                    cx,
                    &local,
                    &mut journal,
                    100,
                    &mut Random(&reject),
                    &mut |_| Ok(1),
                )
            })
            .await?;
        }
        for request in [1, 2, 3] {
            owner.push(
                frozen(8, |out| transport::created([request; 4], true, out))?,
                Origin::Effect,
            )?;
        }

        let due = owner.next_wakeup().ok_or(Error::NotReady)?;
        owner.advance_liveness(due)?;
        // The first route cannot withdraw. Its shared socket still belongs
        // to the other route's reserved SEND result, which can settle now.
        check(matches!(owner.maintenance()?, Some(Activity::Command)))?;
        let negative = owner.effects.back().ok_or(Error::Stale)?;
        ack(negative.frame.bytes(), sending_peer, qid, mid, false)?;
        check(owner.sockets.defaults()[0].pending().is_none() && owner.completions.is_empty())?;
        check(
            owner.maintenance()?.is_none()
                && owner.endpoints() == 2
                && owner.next_wakeup().is_none(),
        )?;

        owner.retire_transport()?;
        check(matches!(owner.expire_detached()?, Some(Activity::Retired)))?;
        check(owner.endpoints.get(first).is_none() && owner.endpoints.get(sending).is_some())?;
        check(matches!(owner.expire_detached()?, Some(Activity::Retired)))?;
        check(owner.endpoints() == 0 && owner.effects.is_empty())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_retries_only_whole_withdrawals_on_the_attached_mq() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let peer = remote.peer();
        let orphan = Identity::from_seed([7; 32]).peer();
        let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
        let (mut owner, old_service) = owner_on_with_endpoints(&local, socket, 3).await?;
        let target = |port| ([127, 0, 0, 1], port).into();
        let attach_receiver = |owner: &mut Communicator<'_>, peer, now| -> Result<(), Error> {
            let policy = owner.transmit;
            let receiver = Receiver::new(
                local.peer(),
                peer,
                gnunet_udp_communicator_core::receive::Policy {
                    secrets: policy.secrets,
                    maximum_secret_bytes: policy.maximum_secret_bytes,
                },
            )?;
            let (receivers, _) = owner.peers.receive_parts()?;
            receivers.reserve_slot()?;
            receivers.insert_reserved(Peer::new(peer, receiver, now))?;
            Ok(())
        };
        let (superseded, _) = add_endpoint(&mut owner, peer, target(31000))?;
        let (orphan_path, _) = add_endpoint(&mut owner, orphan, target(31001))?;
        attach_receiver(&mut owner, orphan, u64::MAX - 1)?;
        owner.retire_transport()?;
        drop(old_service);
        owner.remove_endpoint(orphan_path)?;
        check(owner.peers.next_wakeup().is_none() && owner.transport_loss().is_some())?;
        let (mut service, stream) = crate::test_support::pair().await?;
        owner.reconnect(Connection::from_tcp(stream))?;

        let (boxed, boxed_kx) = add_endpoint(&mut owner, peer, target(31002))?;
        let (initial, initial_kx) = add_endpoint(&mut owner, peer, target(31003))?;
        attach_receiver(&mut owner, peer, 100)?;
        owner.ack = Some(AckWork {
            peer,
            ack: stage_grant(&mut owner, boxed, &local, &remote)?,
            cursor: boxed.offset(),
            watermark: owner.endpoints.generation(),
            release_input: false,
        });
        owner.acknowledge(100)?;
        drain(&mut owner).await?;
        check(matches!(
            Request::decode(&read_frame(&mut service).await?)?,
            Request::Register { .. }
        ))?;
        check(setup(&read_frame(&mut service).await?)? == boxed_kx)?;
        check(setup(&read_frame(&mut service).await?)? == initial_kx)?;
        let boxed_qid = setup(&read_frame(&mut service).await?)?;

        let scratch = Scratch::new()?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        let mid = [7; 8];
        service
            .write_all(&send(peer, initial_kx, mid, &[0, 4, 0, 0])?)
            .await?;
        while owner.io.frame().is_none() {
            poll_fn(|cx| owner.io.poll_read(cx)).await?;
        }
        owner.command(
            &local,
            &mut journal,
            100,
            &mut FixtureEntropy(1),
            &mut |_| Ok(1),
        )?;
        check(!owner.completions.is_empty())?;
        for request in [1, 2, 3] {
            owner.push(
                frozen(8, |out| transport::created([request; 4], true, out))?,
                Origin::Effect,
            )?;
        }

        owner.finish()?;
        check(owner.completions.is_empty() && owner.next_wakeup().is_none())?;
        check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
        check(owner.endpoints.get(superseded).is_none() && owner.effects.len() == 4)?;
        check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
        check(owner.peers.slot(orphan).is_none() && owner.peers.slot(peer).is_some())?;
        check(owner.maintenance()?.is_none() && owner.maintenance()?.is_none())?;

        // One effect can move to the original MQ. That credit permits KX only;
        // the other route keeps both DOWNs together until both fit.
        check(matches!(owner.admit_effect()?, Some(Activity::Admitted)))?;
        check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
        check(owner.endpoints.get(initial).is_none() && owner.endpoints.get(boxed).is_some())?;
        while !matches!(poll_fn(|cx| owner.poll_close(cx)).await?, Activity::Closed) {}
        check(owner.is_quiescent() && owner.peers() == 0 && owner.endpoints() == 0)?;

        for request in [1, 2, 3] {
            check(
                Request::decode(&read_frame(&mut service).await?)?
                    == Request::Created([request; 4], true),
            )?;
        }
        ack(
            &read_frame(&mut service).await?,
            peer,
            initial_kx,
            mid,
            false,
        )?;
        for qid in [initial_kx, boxed_kx, boxed_qid] {
            check(
                Request::decode(&read_frame(&mut service).await?)? == Request::QueueDown(qid, peer),
            )?;
        }
        check(service.read(&mut [0]).await? == 0)
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn a_reacquired_route_cancels_orphan_expiry_without_resetting_receive_time() -> Test {
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let (mut owner, _service) = owner(&local).await?;
    let scratch = Scratch::new()?;
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
    let sender = UdpSocket::bind("127.0.0.1:0").await?;
    let target = sender.local_addr()?;
    let socket = &owner.sockets.defaults()[0];
    let mut packets = Sender::new(
        peer,
        local.peer(),
        socket.layout(),
        TxPolicy::default(),
        100,
    )?;
    let packet = packets.initial(&remote, &[0, 4, 0, 0], 1, 100, &mut FixtureEntropy(1))?;
    let _bytes = sender
        .send_to(packet.bytes(), socket.local_address())
        .await?;
    drain(&mut owner).await?;
    let receipt = owner.sockets.defaults_mut()[0].receive().await?;
    check(matches!(
        owner.incoming(0, &local, &mut journal, receipt, 100, &mut |_| Ok(1))?,
        Some(Activity::Incoming { .. })
    ))?;
    let rx_limit = owner.next_wakeup().ok_or(Error::NotReady)?;
    let (first, _) = owner
        .endpoints
        .contact(peer, target, None)
        .ok_or(Error::Stale)?;
    let other_port = if target.port() == 31000 { 31001 } else { 31000 };
    let other = ([127, 0, 0, 1], other_port).into();
    drain(&mut owner).await?;
    owner.advance_liveness(101)?;
    let EndpointAdmission::New(plan) =
        owner.prepare_endpoint(peer, PeerTarget::new(other)?, 101, &mut |_| Ok(1))?
    else {
        return Err("expected second route".into());
    };
    owner.commit_endpoint(plan)?;
    let (second, _) = owner
        .endpoints
        .contact(peer, other, None)
        .ok_or(Error::Stale)?;
    owner.remove_endpoint(first)?;
    check(owner.next_wakeup() == Some(rx_limit + 1))?;
    owner.remove_endpoint(second)?;
    check(owner.next_wakeup() == Some(rx_limit))?;

    owner.advance_liveness(102)?;
    let EndpointAdmission::New(plan) =
        owner.prepare_endpoint(peer, PeerTarget::new(target)?, 102, &mut |_| Ok(1))?
    else {
        return Err("expected replacement route".into());
    };
    owner.commit_endpoint(plan)?;
    check(owner.next_wakeup() == Some(rx_limit + 2))?;
    owner.advance_liveness(rx_limit)?;
    check(owner.maintenance()?.is_none() && owner.peers() == 1)?;

    let (replacement, _) = owner
        .endpoints
        .contact(peer, target, None)
        .ok_or(Error::Stale)?;
    owner.remove_endpoint(replacement)?;
    check(owner.next_wakeup().is_none())?;
    check(matches!(owner.maintenance()?, Some(Activity::Retired)))?;
    check(owner.peers.slot(peer).is_none() && owner.maintenance()?.is_none())
}

#[tokio::test(flavor = "current_thread")]
async fn peers_with_equal_index_prefixes_keep_separate_ordered_routes() -> Test {
    let local = Identity::from_seed([3; 32]);
    let peer = Identity::from_seed([5; 32]).peer();
    // The opposite Edwards point is valid and shares the same prefix.
    let mut other = peer;
    other[31] ^= 0x80;
    let mut missing = peer;
    missing[30] ^= 1;
    let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
    let (mut owner, _service) = owner_on_with_endpoints(&local, socket, 3).await?;
    let (first, _) = add_endpoint(&mut owner, peer, ([127, 0, 0, 1], 31000).into())?;
    let (middle, _) = add_endpoint(&mut owner, other, ([127, 0, 0, 1], 31001).into())?;
    let (last, _) = add_endpoint(&mut owner, peer, ([127, 0, 0, 1], 31002).into())?;

    {
        let mut routes = owner.endpoints.for_peer_from(peer, 0).map(|(slot, _)| slot);
        check(
            routes.next() == Some(first) && routes.next() == Some(last) && routes.next().is_none(),
        )?;
    }
    check(!owner.endpoints.has_peer(&missing))?;
    let first = owner.endpoints.remove(first).ok_or(Error::Stale)?;
    check(!first.last_for_peer)?;
    let last = owner.endpoints.remove(last).ok_or(Error::Stale)?;
    check(last.last_for_peer && !owner.endpoints.has_peer(&peer))?;
    check(
        owner
            .endpoints
            .for_peer_from(other, 0)
            .next()
            .is_some_and(|(slot, _)| slot == middle),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn only_new_credit_needs_output_room_and_a_queue_id() -> Test {
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let (mut owner, _service) = owner(&local).await?;
    let (slot, _) = add_endpoint(&mut owner, peer, SocketAddr::from(([127, 0, 0, 1], 31000)))?;
    let ack = stage_grant(&mut owner, slot, &local, &remote)?;
    let watermark = owner.endpoints.generation();
    let work = |ack| AckWork {
        peer,
        ack,
        cursor: 0,
        watermark,
        release_input: false,
    };
    let frames = owner.capacity.frames();
    while owner.effects.len() < frames {
        owner.push(
            frozen(8, |out| transport::created([0; 4], true, out))?,
            Origin::Effect,
        )?;
    }
    let first_box = owner.endpoints.next_qid();
    let initial_deadline = owner.next_wakeup().ok_or(Error::NotReady)?;

    owner.ack = Some(work(Ack {
        cmac: [0; 64],
        ..ack
    }));
    check(matches!(owner.acknowledge(101)?, Some(Activity::Command)))?;
    check(
        owner
            .endpoints
            .get(slot)
            .is_some_and(|endpoint| endpoint.last_activity() == 100),
    )?;
    check(owner.endpoints.next_qid() == first_box && owner.effects.len() == frames)?;
    check(owner.next_wakeup() == Some(initial_deadline))?;

    owner.ack = Some(work(ack));
    check(owner.acknowledge(102)?.is_none())?;
    check(owner.ack.as_ref().is_some_and(|work| work.cursor == 0))?;
    check(
        owner
            .endpoints
            .get(slot)
            .is_some_and(|endpoint| endpoint.sender.available() == 0),
    )?;
    check(owner.endpoints.next_qid() == first_box && owner.effects.len() == frames)?;
    check(owner.next_wakeup() == Some(initial_deadline))?;

    check(matches!(owner.admit_effect()?, Some(Activity::Admitted)))?;
    check(matches!(owner.acknowledge(103)?, Some(Activity::Command)))?;
    check(
        owner
            .endpoints
            .get(slot)
            .is_some_and(|endpoint| endpoint.queues().boxed == Some(first_box)),
    )?;
    check(owner.effects.len() == frames)?;
    check(owner.next_wakeup() == Some(initial_deadline + 3))?;

    owner.ack = Some(work(ack));
    check(matches!(owner.acknowledge(104)?, Some(Activity::Command)))?;
    check(owner.endpoints.get(slot).is_some_and(|endpoint| {
        endpoint.last_activity() == 104 && endpoint.sender.available() == u64::from(ack.allowed)
    }))?;
    check(owner.next_wakeup() == Some(initial_deadline + 4))?;
    check(owner.endpoints.next_qid() == first_box + 1 && owner.effects.len() == frames)
}

#[tokio::test(flavor = "current_thread")]
async fn ack_continues_in_slot_order_without_granting_to_a_reused_slot() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let scratch = Scratch::new()?;
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let peer = remote.peer();
        let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
        let (mut owner, mut service) = owner_on_with_endpoints(&local, socket, 3).await?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        let target = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let (first, _) = add_endpoint(&mut owner, peer, target(31000))?;
        let (retired, _) = add_endpoint(&mut owner, peer, target(31001))?;
        let (last, _) = add_endpoint(&mut owner, peer, target(31002))?;
        let grant = stage_grant(&mut owner, first, &local, &remote)?;
        check(stage_grant(&mut owner, retired, &local, &remote)? == grant)?;
        check(stage_grant(&mut owner, last, &local, &remote)? == grant)?;
        drain(&mut owner).await?;

        service.write_all(&backchannel(peer, grant)?).await?;
        while owner.io.frame().is_none() {
            check(matches!(
                poll_fn(|cx| owner.io.poll_read(cx)).await?,
                ReadStep::Progress { .. }
            ))?;
        }
        owner.command(
            &local,
            &mut journal,
            100,
            &mut FixtureEntropy(1),
            &mut |_| Ok(1),
        )?;
        owner.acknowledge(101)?;
        let credit = |owner: &Communicator<'_>, slot| {
            owner
                .endpoints
                .get(slot)
                .map(|endpoint| endpoint.sender.available())
        };
        check(credit(&owner, first) == Some(4) && credit(&owner, last) == Some(0))?;
        check(matches!(
            owner.retire_endpoint(retired, None)?,
            Some(Activity::Retired)
        ))?;
        let (reused, _) = add_endpoint(&mut owner, peer, target(31003))?;
        check(reused == retired)?;
        check(stage_grant(&mut owner, reused, &local, &remote)? == grant)?;

        owner.acknowledge(101)?;
        check(credit(&owner, last) == Some(4) && credit(&owner, reused) == Some(0))?;
        owner.acknowledge(101)?;
        check(owner.ack.is_none() && owner.io.frame().is_none())?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn restored_kx_and_box_queues_reject_old_qids_and_keep_unspent_credit() -> Test {
    tokio::time::timeout(Duration::from_secs(5), async {
        let scratch = Scratch::new()?;
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let peer = remote.peer();
        let destination = UdpSocket::bind("127.0.0.1:0").await?;
        let (mut owner, mut service) = owner(&local).await?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        let (slot, old_kx) = add_endpoint(&mut owner, peer, destination.local_addr()?)?;
        let reject = Cell::new(false);
        let sent = Cell::new(0);
        let old_source = async {
            read_frame(&mut service).await?;
            check(setup(&read_frame(&mut service).await?)? == old_kx)?;
            service.write_all(&send(peer, old_kx, [1; 8], &[0, 4, 0, 0])?).await?;
            ack(&read_frame(&mut service).await?, peer, old_kx, [1; 8], true)?;
            let mut packet = [0; 2048];
            let size = destination.recv(&mut packet).await?;
            let mut plaintext = [0; 2048];
            let opened = handshake::open(&remote, &packet[..size], &mut plaintext)?;
            let grant = Ack { allowed: 4, cmac: *opened.cmac().ok_or(Error::Stale)? };
            service.write_all(&backchannel(peer, grant)?).await?;
            setup(&read_frame(&mut service).await?)
        };
        let old_box = tokio::select! {
            result = drive(&mut owner, &local, &mut journal, &reject, &sent) => {
                result?;
                return Err("original driver stopped before loss".into());
            }
            result = old_source => result?,
        };
        drop(service);
        check(matches!(
            drive(&mut owner, &local, &mut journal, &reject, &sent).await,
            Err(error) if matches!(error.downcast_ref::<Failure>(), Some(Failure::TransportEof))
        ))?;
        check(owner.transport_loss().is_some())?;
        let (mut service, stream) = crate::test_support::pair().await?;
        owner.reconnect(Connection::from_tcp(stream))?;

        let sent_box = Cell::new(false);
        let new_source = async {
            read_frame(&mut service).await?;
            let fresh_kx = setup(&read_frame(&mut service).await?)?;
            let message = read_frame(&mut service).await?;
            let Request::QueueSetup(fresh_box, _) = Request::decode(&message)? else {
                return Err("no restored BOX queue".into());
            };
            check(fresh_kx > old_box && fresh_box.id > fresh_kx && fresh_box.length == 4)?;
            for qid in [old_kx, old_box] {
                service.write_all(&send(peer, qid, [2; 8], &[0, 4, 0, 0])?).await?;
                ack(&read_frame(&mut service).await?, peer, qid, [2; 8], false)?;
            }
            service.write_all(&send(peer, fresh_box.id, [3; 8], &[0, 4, 0, 0])?).await?;
            ack(&read_frame(&mut service).await?, peer, fresh_box.id, [3; 8], true)?;
            let mut packet = [0; 2048];
            destination.recv(&mut packet).await?;
            check(destination.try_recv(&mut packet).is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))?;
            Ok::<(), Box<dyn std::error::Error>>(())
        };
        tokio::select! {
            result = drive_observed(&mut owner, &local, &mut journal, &reject, |event| {
                if let Activity::NativeSent { mode, .. } = event {
                    check(matches!(mode, Mode::Box { sequence: 1, .. }) && !sent_box.replace(true))?;
                }
                Ok(())
            }) => result?,
            result = new_source => result?,
        }
        check(sent.get() == 1 && sent_box.get())?;
        check(owner.endpoints.get(slot).is_some_and(|endpoint| endpoint.sender.available() == 3))
    })
    .await?
}
