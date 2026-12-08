//! Real common Job admission/pump boundaries with bounded local Flow fixtures.
//! Route setup is a trusted-host assumption here, not a network/authentication
//! receipt; no native write or remote acknowledgement is synthesized.
use super::*;
use gnunet_wire::official::communicator as wire;

struct NoSigning;
impl Signer for NoSigning {
    fn identity(&self) -> PeerId {
        PeerId([1; 32])
    }
    fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
        Err(Error::Unsupported)
    }
}
struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(19);
        Ok(())
    }
}
fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Conflict) }
}
fn fixture() -> Result<(Engine, ClientId, ClientId, PeerId, PeerId), Error> {
    let mut engine = Engine::new(NoSigning.identity(), Limits::default())?;
    let origin = engine.accept()?;
    let other_origin = engine.accept()?;
    let peer = PeerId([2; 32]);
    let other_peer = PeerId([3; 32]);
    let source = engine.dv_attach_source(NoSigning.identity())?;
    for target in [peer, other_peer] {
        engine.dv_install_path(
            &source,
            target,
            dv_bridge::test_box_mtu(1024)?,
            gnunet_types::Duration(1_000),
            Times::shared_coordinate(0),
        )?;
    }
    let index = engine.peers.position(peer).ok_or(Error::NotFound)?;
    // One small reliable packet fits; the older large packet cannot yet be
    // admitted. This is retained Flow state, not an invented packet grant.
    engine.peers[index].outbound_window = 72;
    Ok((engine, origin, other_origin, peer, other_peer))
}

#[test]
fn flow_sequence_wraps_on_the_wire_without_stopping_the_scheduler() -> Result<(), Error> {
    let mut engine = Engine::new(NoSigning.identity(), Limits::default())?;
    let peer = PeerId([2; 32]);
    let source = engine.dv_attach_source(NoSigning.identity())?;
    let start = Times::shared_coordinate(0);
    engine.dv_install_path(
        &source,
        peer,
        dv_bridge::test_box_mtu(1024)?,
        gnunet_types::Duration(FLOW_KEEPALIVE + 1),
        start,
    )?;
    let slot = engine.peers.position(peer).ok_or(Error::NotFound)?;
    engine.peers[slot].flow_sequence = u32::MAX;
    engine.tick(0, &mut FixedEntropy)?;
    let demand = engine
        .monotime_demand()
        .ok_or(Error::NotReady)?
        .id()
        .clone();
    engine.supply_monotime(
        &demand,
        crate::monotime::Span::checked(1, FLOW_KEEPALIVE)?,
        start,
    )?;

    let mut previous = 0;
    for (now, sequence) in [(0, u32::MAX), (FLOW_KEEPALIVE, 0)] {
        check(engine.tick(now, &mut FixedEntropy)? == WorkStatus::Ready)?;
        let packet = engine.dv_virtual_packet().ok_or(Error::NotFound)?;
        let flow = Flow::decode(packet.bytes)?;
        check(packet.target == peer && flow.sequence == sequence && flow.sender_time > previous)?;
        previous = flow.sender_time;
        let id = packet.id();
        engine.dv_try_virtual(&id, |_, _| Ok::<(), Error>(()))??;
    }
    Ok(())
}

#[test]
fn default_first_pass_preserves_source_order_without_waiting_for_remote_ack() -> Result<(), Error> {
    let (mut engine, origin, other_origin, peer, other_peer) = fixture()?;
    let large = message(64, 200)?;
    let small = message(64, 40)?;
    engine.enqueue(peer, &large, Some(origin.clone()), Traffic::Payload)?;
    let older = engine.job_serial;
    engine.enqueue(peer, &small, Some(origin.clone()), Traffic::Payload)?;
    let later = engine.job_serial;
    let flow = Flow {
        sequence: 1,
        inbound_window: p2p::DEFAULT_WINDOW,
        outbound_sent: 0,
        outbound_window: p2p::DEFAULT_WINDOW,
        sender_time: 0,
        rtt: 0,
        sync_ready: false,
    }
    .encode();
    engine.enqueue(peer, &flow, None, Traffic::Flow)?;
    engine.enqueue(peer, &small, Some(other_origin.clone()), Traffic::Payload)?;
    engine.enqueue(other_peer, &small, Some(origin.clone()), Traffic::Payload)?;
    engine.pump(0, &mut FixedEntropy, false)?;
    check(
        engine
            .dv_virtual_packet_where(|packet| {
                packet.target == peer && packet.origin == Some(&origin)
            })
            .is_none(),
    )?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.without_fc)
            .is_some(),
    )?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.origin == Some(&other_origin))
            .is_some(),
    )?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.target == other_peer)
            .is_some(),
    )?;

    let index = engine.peers.position(peer).ok_or(Error::NotFound)?;
    engine.peers[index].outbound_window = 1024;
    engine.pump(0, &mut FixedEntropy, false)?;
    let old_job = engine
        .jobs
        .iter()
        .find(|job| job.id == older)
        .ok_or(Error::NotFound)?;
    let new_job = engine
        .jobs
        .iter()
        .find(|job| job.id == later)
        .ok_or(Error::NotFound)?;
    // Both first passes are now staged, while genuine remote coverage is still
    // absent. The old ACK debt must not hold the later original indefinitely.
    check(!old_job.fresh() && !old_job.complete() && !new_job.fresh())?;
    let first = engine
        .dv_virtual_packet_where(|packet| packet.target == peer && packet.origin == Some(&origin))
        .ok_or(Error::NotFound)?;
    check(p2p::Reliable::decode(first.bytes)?.message == large.as_slice())?;
    let first_id = first.id();
    engine.dv_try_virtual(&first_id, |_, _| Ok::<(), Error>(()))??;
    let next = engine
        .dv_virtual_packet_where(|packet| packet.target == peer && packet.origin == Some(&origin))
        .ok_or(Error::NotFound)?;
    check(p2p::Reliable::decode(next.bytes)?.message == small.as_slice())
}

#[test]
fn explicit_reordering_preferences_keep_their_existing_first_pass_admission() -> Result<(), Error> {
    for preference in [32, 256] {
        let (mut engine, origin, _, peer, _) = fixture()?;
        engine.enqueue(
            peer,
            &message(64, 200)?,
            Some(origin.clone()),
            Traffic::Payload,
        )?;
        engine.enqueue(
            peer,
            &message(64, 40)?,
            Some(origin.clone()),
            Traffic::Payload,
        )?;
        engine.jobs.back_mut().ok_or(Error::NotFound)?.preferences = preference;
        engine.pump(0, &mut FixedEntropy, false)?;
        check(
            engine
                .dv_virtual_packet_where(|packet| packet.origin == Some(&origin))
                .is_some_and(|packet| {
                    p2p::Reliable::decode(packet.bytes).is_ok_and(|body| body.message.len() == 40)
                }),
        )?;
    }
    Ok(())
}

#[test]
fn expiring_an_unstaged_original_releases_its_stream_head() -> Result<(), Error> {
    let (mut engine, origin, _, peer, _) = fixture()?;
    let large = message(64, 200)?;
    let small = message(64, 40)?;
    engine.enqueue(peer, &large, Some(origin.clone()), Traffic::Payload)?;
    engine.jobs.back_mut().ok_or(Error::NotFound)?.expires = 10;
    engine.enqueue(peer, &small, Some(origin), Traffic::Payload)?;

    engine.pump(10, &mut FixedEntropy, true)?;
    check(engine.dv_virtual_packet_where(|_| true).is_none())?;
    engine.expire_outbound(10)?;
    engine.pump(10, &mut FixedEntropy, false)?;
    let packet = engine
        .dv_virtual_packet_where(|_| true)
        .ok_or(Error::NotFound)?;
    check(p2p::Reliable::decode(packet.bytes)?.message == small.as_slice())
}

fn send_queue_request(
    engine: &mut Engine,
    owner: &ClientId,
    request: wire::Request<'_>,
) -> Result<(), Error> {
    let mut input = [0; 128];
    let size = request.encode(&mut input)?;
    check(
        engine.receive(owner, &input[..size], 0, &mut NoSigning, &mut FixedEntropy)?
            == ReceiveOutcome::Accepted,
    )
}

fn expect_send(
    engine: &mut Engine,
    owner: &ClientId,
    peer: PeerId,
    queue: u32,
) -> Result<(), Error> {
    let Some(Output::Frame { client, bytes }) = engine.output() else {
        return Err(Error::NotFound);
    };
    check(
        client == *owner
            && matches!(wire::Response::decode(&bytes)?, wire::Response::Send(id, _, target, _)
                if id == queue && target == peer.0)
            && engine.output().is_none(),
    )
}

#[test]
fn direct_queue_precedence_survives_single_and_bulk_retirement() -> Result<(), Error> {
    check_direct_queue_precedence(0)?;
    check_direct_queue_precedence(8)
}

fn check_direct_queue_precedence(extra_peers: u8) -> Result<(), Error> {
    let mut engine = Engine::new(NoSigning.identity(), Limits::default())?;
    let first = engine.accept()?;
    let second = engine.accept()?;
    for owner in [&first, &second] {
        send_queue_request(
            &mut engine,
            owner,
            wire::Request::Register {
                characteristics: wire::Characteristics::Reliable,
                can_burst: false,
                prefix: b"tcp",
            },
        )?;
    }

    let peer = PeerId([4; 32]);
    let other = PeerId([3; 32]);
    for (owner, id, target, priority) in [
        (&first, 1, peer, 2),
        (&second, 2, other, 100),
        (&second, 3, peer, 2),
        (&first, 4, peer, 3),
    ] {
        let q = wire::Queue {
            id,
            peer: target.0,
            network: 1,
            mtu: 1024,
            length: u64::MAX,
            priority,
            status: 0,
        };
        send_queue_request(
            &mut engine,
            owner,
            wire::Request::QueueSetup(q, b"tcp-test"),
        )?;
        // Original validation jobs remain on their specific physical queue.
        expect_send(&mut engine, owner, target, id)?;
    }
    for suffix in 0..extra_peers {
        let q = wire::Queue {
            id: 5 + u32::from(suffix),
            peer: [10 + suffix; 32],
            network: 1,
            mtu: 1024,
            length: 0,
            priority: 0,
            status: 0,
        };
        send_queue_request(
            &mut engine,
            &second,
            wire::Request::QueueSetup(q, b"tcp-extra"),
        )?;
    }

    let send = |engine: &mut Engine, target| -> Result<(), Error> {
        let challenge = Challenge {
            nonce: [0; 32],
            origin: 0,
        }
        .encode();
        engine.enqueue(target, &challenge, None, Traffic::Control)?;
        check(engine.pump(0, &mut FixedEntropy, false)? == WorkStatus::Ready)
    };
    send(&mut engine, peer)?;
    expect_send(&mut engine, &first, peer, 4)?;

    send_queue_request(&mut engine, &first, wire::Request::QueueDown(4, peer.0))?;
    // Removing the winner reveals a tie. The original queue order survives.
    send(&mut engine, peer)?;
    expect_send(&mut engine, &first, peer, 1)?;

    engine.close(&first)?;
    send(&mut engine, peer)?;
    expect_send(&mut engine, &second, peer, 3)?;
    send(&mut engine, other)?;
    expect_send(&mut engine, &second, other, 2)
}
