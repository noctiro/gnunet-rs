//! Pure Engine tests of the trusted host delivery port. The admitted ingress
//! below exercises local ownership only; it is not an AEAD/signature grant or
//! an end-to-end BOX acceptance receipt. Purpose35 responses use real signatures.
use super::*;
use alloc::vec;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_wire::official::{
    FrameBuffer,
    communicator::{Characteristics, Queue as WireQueue, Request as WireRequest},
};

struct Key(EddsaPrivateKey);
impl Signer for Key {
    fn identity(&self) -> PeerId {
        PeerId(*self.0.public_key().as_bytes())
    }
    fn sign_validation(&mut self, region: &[u8; 48]) -> Result<[u8; 64], Error> {
        Ok(*self.0.sign(p2p::CHALLENGE_PURPOSE, region)?.as_bytes())
    }
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Ok(())
    }
}
fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Conflict) }
}
fn wire(request: WireRequest<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; request.encoded_len()?];
    request.encode(&mut bytes)?;
    Ok(bytes)
}
fn times(now: u64) -> Times {
    Times::new(MonoInstant(now), AbsoluteTime::from_micros(1_000_000 + now))
}
fn response(key: &mut Key, challenge: Challenge, validity: u64) -> Result<Validation, Error> {
    Ok(Validation {
        signature: key.sign_validation(&Validation::signed_region(&challenge.nonce, validity))?,
        nonce: challenge.nonce,
        origin: challenge.origin,
        validity,
    })
}

#[test]
fn direct_queue_observations_expire_without_an_engine_turn() -> Result<(), Error> {
    let h = Harness::new()?;
    let view = h.engine.dv_direct_queue_view(times(10))?;
    let original = view.observation().ok_or(Error::NotReady)?;
    check(view.iter().count() == 1)?;

    let deadline = 1_000_010;
    let before = h.engine.dv_direct_queue_view(Times::new(
        MonoInstant(deadline - 1),
        AbsoluteTime::from_micros(1),
    ))?;
    check(before.unchanged_since(&original) && before.iter().count() == 1)?;
    let expired = h.engine.dv_direct_queue_view(times(deadline))?;
    check(!expired.unchanged_since(&original) && expired.iter().next().is_none())?;
    check(h.engine.monotonic_now() == MonoInstant(10))?;
    let after = expired.observation().ok_or(Error::NotReady)?;
    check(!view.unchanged_since(&after) && view.iter().count() == 1)?;

    let other = Harness::new()?;
    check(
        !other
            .engine
            .dv_direct_queue_view(times(10))?
            .unchanged_since(&original),
    )
}

#[test]
fn direct_queue_observations_change_on_validation_and_retirement() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let at = times(10);
    let before = h
        .engine
        .dv_direct_queue_view(at)?
        .observation()
        .ok_or(Error::NotReady)?;
    let signed = response(&mut h.remote, h.challenge, 2_000_000)?.encode();
    h.engine.receive_at(
        &h.comm,
        &wire(WireRequest::Incoming {
            flow_control: false,
            flow_id: [0; 8],
            validity: 1_000_000,
            peer: h.remote.identity().0,
            neighbour: [0; 32],
            message: &signed,
        })?,
        at,
        &mut h.local,
        &mut h.random,
    )?;
    let validated = h.engine.dv_direct_queue_view(at)?;
    check(!validated.unchanged_since(&before) && validated.iter().map(|q| q.queue()).eq([1, 2]))?;
    let current = validated.observation().ok_or(Error::NotReady)?;

    // A new same-peer queue inherits the still-valid original bound.
    let _challenge = add_queue(
        &mut h.engine,
        &h.comm,
        h.carrier,
        3,
        u64::MAX,
        &mut h.local,
        &mut h.random,
    )?;
    let inherited = h.engine.dv_direct_queue_view(at)?;
    check(
        !inherited.unchanged_since(&current) && inherited.iter().map(|q| q.queue()).eq([1, 2, 3]),
    )?;
    let before = inherited.observation().ok_or(Error::NotReady)?;

    h.engine.route_down(&h.comm, h.carrier, 1)?;
    let remaining = h.engine.dv_direct_queue_view(at)?;
    check(!remaining.unchanged_since(&before) && remaining.iter().map(|q| q.queue()).eq([2, 3]))?;
    let before = remaining.observation().ok_or(Error::NotReady)?;

    h.engine.close(&h.comm)?;
    let closed = h.engine.dv_direct_queue_view(at)?;
    check(!closed.unchanged_since(&before) && closed.iter().next().is_none())
}

#[test]
fn retired_dv_source_preserves_direct_communicator_send_receipt() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let queue = h.engine.dv_direct_queue(&h.comm, h.carrier, 1, times(10))?;
    let input = message(dv::LEARN_TYPE, 4)?;
    let prepared = h
        .engine
        .dv_prepare_send(&queue, &input, true, Duration(100), times(10))?;
    let (send, owner, bytes) = h
        .engine
        .dv_commit_send(prepared, times(10))
        .map_err(|refused| refused.reason)?;
    h.engine.dv_ipc_progress(&send, bytes.len(), true)?;

    let peer = h.remote.identity();
    h.engine.dv_install_path(
        &h.source,
        peer,
        test_box_mtu(1024)?,
        Duration(100),
        times(10),
    )?;
    h.engine.dv_retire_source(&h.source)?;
    check(!h.engine.dv_source_active() && test_virtual_path(&h.engine, peer, 10).is_none())?;
    check(h.engine.dv_send_owner(&send)? == &owner && owner == h.comm)?;
    check(h.engine.dv_send_state(&send)?.packet.is_none())?;

    let message_id = bytes[8..16].try_into().map_err(|_| Error::Truncated)?;
    h.engine.receive_at(
        &owner,
        &wire(WireRequest::Sent {
            queue: queue.queue(),
            peer: queue.peer().0,
            message_id,
            status: 1,
        })?,
        times(11),
        &mut h.local,
        &mut h.random,
    )?;
    let state = h
        .engine
        .dv_take_send(send)
        .map_err(|refused| refused.reason)?;
    check(state.ipc_written && state.packet == Some(PacketOutcome::Written))?;
    let replacement = h.engine.dv_attach_source(h.local.identity())?;
    h.engine.dv_install_path(
        &replacement,
        peer,
        test_box_mtu(1024)?,
        Duration(100),
        times(11),
    )?;
    check(replacement != h.source && test_virtual_path(&h.engine, peer, 11).is_some())
}

#[test]
fn out_of_order_callbacks_keep_bounded_completion_order_and_original_owner() -> Result<(), Error> {
    let limits = Limits {
        messages: 8,
        ..Limits::default()
    };
    let mut h = Harness::with_limits(limits, u64::MAX)?;
    let foreign = h.engine.accept()?;
    h.engine.receive(
        &foreign,
        &wire(WireRequest::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"unix",
        })?,
        10,
        &mut h.local,
        &mut h.random,
    )?;
    let owner = h.comm.clone();
    let queue = h.engine.dv_direct_queue(&owner, h.carrier, 1, times(10))?;
    let callback = |h: &mut Harness, from: &ClientId, message_id, status| {
        h.engine.receive_maintenance_at(
            from,
            &wire(WireRequest::Sent {
                queue: queue.queue(),
                peer: queue.peer().0,
                message_id,
                status,
            })?,
            times(11),
            &mut h.local,
            &mut h.random,
        )
    };
    let input = message(dv::LEARN_TYPE, 4)?;
    let send = |engine: &mut Engine, time, lifetime| -> Result<_, Error> {
        let prepared =
            engine.dv_prepare_send(&queue, &input, true, Duration(lifetime), times(time))?;
        let (id, committed_owner, bytes) = engine
            .dv_commit_send(prepared, times(time))
            .map_err(|refused| refused.reason)?;
        check(committed_owner == owner)?;
        engine.dv_ipc_progress(&id, bytes.len(), true)?;
        Ok(id)
    };
    let original_attempts = h.engine.snapshot().attempts;
    let mut pending = Vec::new();
    for _ in 1..limits.messages {
        pending.push(send(&mut h.engine, 10, 100)?);
    }
    let oldest_mid = pending.first().ok_or(Error::NotFound)?.mid;
    let delayed = send(&mut h.engine, 10, 1)?;
    let evicted_mid = delayed.mid;
    check(callback(&mut h, &foreign, evicted_mid, -1) == Err(Error::Stale))?;
    check(h.engine.snapshot().attempts == original_attempts + limits.messages)?;

    // The newest MID enters completion history first, by expiry. A late native
    // result still belongs to its DV receipt after this tombstone is evicted.
    h.engine.expire_outbound(11)?;
    check(h.engine.dv_send_state(&delayed)?.packet.is_none())?;
    for (peer, wrong_queue) in [(h.remote.identity(), queue.queue()), (queue.peer(), 2)] {
        check(
            h.engine.receive_maintenance_at(
                &owner,
                &wire(WireRequest::Sent {
                    queue: wrong_queue,
                    peer: peer.0,
                    message_id: evicted_mid,
                    status: 1,
                })?,
                times(11),
                &mut h.local,
                &mut h.random,
            ) == Err(Error::Stale),
        )?;
    }

    for id in pending.into_iter().rev() {
        check(callback(&mut h, &owner, id.mid, 1)?.is_some())?;
        let settled = h
            .engine
            .dv_take_send(id)
            .map_err(|refused| refused.reason)?;
        check(settled.packet == Some(PacketOutcome::Written))?;
    }
    check(h.engine.snapshot().attempts == original_attempts)?;
    check(callback(&mut h, &foreign, evicted_mid, -1) == Err(Error::Stale))?;

    let next = send(&mut h.engine, 11, 100)?;
    check(callback(&mut h, &owner, next.mid, 1)?.is_some())?;
    check(callback(&mut h, &foreign, oldest_mid, -1) == Err(Error::Stale))?;
    let before = h.engine.snapshot();
    check(callback(&mut h, &foreign, evicted_mid, -1)?.is_some())?;
    check(callback(&mut h, &owner, oldest_mid, -1)?.is_some())?;
    let after = h.engine.snapshot();
    check(
        after.ignored_local_callbacks == before.ignored_local_callbacks + 1
            && after.attempts == before.attempts
            && after.queues == before.queues,
    )?;
    check(h.engine.dv_send_state(&delayed)?.packet.is_none())?;
    check(callback(&mut h, &owner, evicted_mid, 1)?.is_some())?;
    let settled = h
        .engine
        .dv_take_send(delayed)
        .map_err(|refused| refused.reason)?;
    check(settled.packet == Some(PacketOutcome::Written))
}

#[test]
fn bound_transfer_resumes_when_a_completed_native_receipt_is_released() -> Result<(), Error> {
    let limits = Limits {
        messages: 8,
        ..Limits::default()
    };
    let mut h = Harness::with_limits(limits, u64::MAX)?;
    let time = times(10);
    let queue = h.engine.dv_direct_queue(&h.comm, h.carrier, 1, time)?;
    let body = message(dv::LEARN_TYPE, 4)?;
    let mut first = None;
    for _ in 0..limits.messages {
        let prepared = h
            .engine
            .dv_prepare_send(&queue, &body, true, Duration(100), time)?;
        let (id, owner, bytes) = h
            .engine
            .dv_commit_send(prepared, time)
            .map_err(|r| r.reason)?;
        h.engine.dv_ipc_progress(&id, bytes.len(), true)?;
        h.engine.receive_maintenance_at(
            &owner,
            &wire(WireRequest::Sent {
                queue: queue.queue(),
                peer: queue.peer().0,
                message_id: id.mid,
                status: 1,
            })?,
            time,
            &mut h.local,
            &mut h.random,
        )?;
        if first.is_none() {
            first = Some(id);
        }
    }
    h.engine.dv_enqueue_transfer(
        &h.source,
        &queue,
        body.as_slice().into(),
        true,
        Duration(100),
        time,
    )?;
    assert_eq!(h.engine.pump(10, &mut h.random, false)?, WorkStatus::Ready);
    assert!(h.engine.output().is_none());
    assert_eq!(h.engine.snapshot().pending, 1);

    h.engine
        .dv_take_send(first.ok_or(Error::NotFound)?)
        .map_err(|r| r.reason)?;
    assert_eq!(h.engine.pump(10, &mut h.random, false)?, WorkStatus::Ready);
    let Some(Output::Frame { client, bytes }) = h.engine.output() else {
        return Err(Error::NotFound);
    };
    assert_eq!(client, h.comm);
    assert!(
        matches!(gnunet_wire::official::communicator::Response::decode(&bytes)?,
        gnunet_wire::official::communicator::Response::Send(id, _, peer, payload)
        if id == queue.queue() && peer == h.carrier.0 && payload == body)
    );
    Ok(())
}

fn add_queue(
    engine: &mut Engine,
    owner: &ClientId,
    peer: PeerId,
    id: u32,
    length: u64,
    key: &mut Key,
    random: &mut Random,
) -> Result<Challenge, Error> {
    let request = WireRequest::QueueSetup(
        WireQueue {
            id,
            peer: peer.0,
            network: 1,
            mtu: 1024,
            length,
            priority: 0,
            status: 0,
        },
        b"unix-/private/engine-control-test",
    );
    engine.receive(owner, &wire(request)?, 10, key, random)?;
    let mut challenge = None;
    while let Some(output) = engine.output() {
        if let Output::Frame { bytes, .. } = output
            && Frame::decode(&bytes)?.header().message_type().value() == 1209
            && bytes.get(16..48) == Some(peer.0.as_slice())
            && Frame::decode(bytes.get(48..).ok_or(Error::Truncated)?)?
                .header()
                .message_type()
                .value()
                == 1303
        {
            challenge = Some(Challenge::decode(&bytes[48..])?);
        }
    }
    challenge.ok_or(Error::NotFound)
}
struct Harness {
    engine: Engine,
    comm: ClientId,
    core: ClientId,
    local: Key,
    carrier: PeerId,
    remote: Key,
    challenge: Challenge,
    random: Random,
    source: Source,
}
impl Harness {
    fn new() -> Result<Self, Error> {
        Self::with_target_credit(u64::MAX)
    }
    fn with_target_credit(target_credit: u64) -> Result<Self, Error> {
        Self::with_limits(Limits::default(), target_credit)
    }
    fn with_limits(limits: Limits, target_credit: u64) -> Result<Self, Error> {
        let mut local = Key(EddsaPrivateKey::from_seed([1; 32]));
        let mut carrier = Key(EddsaPrivateKey::from_seed([2; 32]));
        let remote = Key(EddsaPrivateKey::from_seed([3; 32]));
        let mut random = Random(0);
        let mut engine = Engine::new(local.identity(), limits)?;
        let comm = engine.accept()?;
        let core = engine.accept()?;
        engine.receive(
            &comm,
            &wire(WireRequest::Register {
                characteristics: Characteristics::Reliable,
                can_burst: false,
                prefix: b"unix",
            })?,
            10,
            &mut local,
            &mut random,
        )?;
        let mut start = [0; 40];
        CoreRequest::Start(gnunet_client::transport::Start::new(
            Some(local.identity()),
            true,
        ))
        .encode(&mut start)?;
        engine.receive(&core, &start, 10, &mut local, &mut random)?;
        let challenge = add_queue(
            &mut engine,
            &comm,
            carrier.identity(),
            1,
            u64::MAX,
            &mut local,
            &mut random,
        )?;
        let signed = response(&mut carrier, challenge, 1_000_000)?.encode();
        engine.receive(
            &comm,
            &wire(WireRequest::Incoming {
                flow_control: false,
                flow_id: [0; 8],
                validity: 1_000_000,
                peer: carrier.identity().0,
                neighbour: [0; 32],
                message: &signed,
            })?,
            10,
            &mut local,
            &mut random,
        )?;
        let challenge = add_queue(
            &mut engine,
            &comm,
            remote.identity(),
            2,
            target_credit,
            &mut local,
            &mut random,
        )?;
        let source = engine.dv_attach_source(local.identity())?;
        Ok(Self {
            engine,
            comm,
            core,
            local,
            carrier: carrier.identity(),
            remote,
            challenge,
            random,
            source,
        })
    }
    fn admit_port(&mut self, now: u64) -> Result<Ingress, Error> {
        // This header reserves only the production Engine's physical-ingress
        // record. This pure test assumes its caller's separate authentication;
        // no cryptographic BOX acceptance is manufactured by the helper.
        let outer = message(dv::BOX_TYPE, 4)?;
        let incoming = wire(WireRequest::Incoming {
            flow_control: false,
            flow_id: [0; 8],
            validity: 1_000_000,
            peer: self.carrier.0,
            neighbour: [0; 32],
            message: &outer,
        })?;
        self.engine.dv_try_native_incoming(
            &self.source,
            &self.comm,
            incoming.as_slice().into(),
            times(now),
            |_, original, _| Ok(original),
        )?
    }
    fn port(&mut self, peer: PeerId, input: &[u8], now: u64) -> Result<Delivery, Error> {
        let original = self.admit_port(now)?;
        let id = original.id();
        let result = self
            .engine
            .dv_deliver(&id, peer, input.into(), times(now), &mut self.local);
        self.engine
            .dv_finish_incoming(original)
            .map_err(|refused| refused.reason)?;
        result
    }
    fn payloads(&mut self) -> Result<usize, Error> {
        let mut count = 0;
        while let Some(output) = self.engine.output() {
            if let Output::Frame { client, bytes } = output
                && client == self.core
                && Frame::decode(&bytes)?.header().message_type().value() == 365
            {
                count += 1;
            }
        }
        Ok(count)
    }
}
fn reliable(inner: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; 24 + inner.len()];
    p2p::Reliable {
        countdown: 0,
        uuid: [7; 16],
        message: inner,
    }
    .encode(&mut out)?;
    Ok(out)
}
fn offer(frame: &mut FrameBuffer, backed: bool) -> FrameInput<'_> {
    if backed {
        frame.input()
    } else {
        frame.bytes().into()
    }
}

#[test]
fn raw_native_bounds_and_fc_survive_duplicates_held_inbox_and_refusal_reset() -> Result<(), Error> {
    let mut h = Harness::new()?;
    // Use the existing two bounded owners, not a test-only staging queue.
    h.engine.limits.messages = 1;
    let outer = message(dv::BOX_TYPE, 4)?;
    let first = wire(WireRequest::Incoming {
        flow_control: true,
        flow_id: [1; 8],
        validity: 1_000_000,
        peer: h.carrier.0,
        neighbour: [0; 32],
        message: &outer,
    })?;
    let second = wire(WireRequest::Incoming {
        flow_control: true,
        flow_id: [2; 8],
        validity: 1_000_000,
        peer: h.carrier.0,
        neighbour: [0; 32],
        message: &outer,
    })?;
    let absolute_until = AbsoluteTime::from_micros(1_000_080);
    for bytes in [&first, &second] {
        h.engine.receive_dv_at(
            NativeInput {
                source: &h.source,
                owner: &h.comm,
                frame: bytes.as_slice().into(),
                until: MonoInstant(70),
                absolute_until,
            },
            times(10),
            &mut h.local,
            &mut h.random,
        )?;
    }
    check(
        h.engine.dv_inbox().is_some()
            && h.engine.dv_bridge.ingresses.is_empty()
            && h.engine.held.len() == 1,
    )?;
    check(h.engine.dv_source_debts(&h.source) == 2)?;
    // The second token currently lives only in Held, the first in Inbox. Both
    // must reject a duplicate before time/owner/bounds or FC can change.
    for bytes in [&first, &second] {
        check(matches!(
            h.engine.receive_dv_at(
                NativeInput {
                    source: &h.source,
                    owner: &h.comm,
                    frame: bytes.as_slice().into(),
                    until: MonoInstant(100),
                    absolute_until: AbsoluteTime::from_micros(1_000_100),
                },
                times(11),
                &mut h.local,
                &mut h.random,
            ),
            Err(Error::Conflict)
        ))?;
    }
    check(h.engine.monotonic_now() == MonoInstant(10))?;
    check(h.engine.dv_source_debts(&h.source) == 2 && h.engine.buffered_bytes() == 8)?;
    // Merely retaining either original must not acknowledge its communicator.
    check(h.engine.output().is_none())?;
    let first_id = h.engine.dv_inbox().ok_or(Error::NotFound)?.id;
    check(h.engine.dv_drop_inbox(&first_id)? == IngressEnd::AckQueued)?;
    let Some(Output::Frame { client, bytes }) = h.engine.output() else {
        return Err(Error::NotFound);
    };
    check(client == h.comm && bytes.get(8..16) == Some([1; 8].as_slice()))?;
    h.engine.pump_held()?;
    check(h.engine.held.is_empty())?;
    let packet = h.engine.dv_inbox().ok_or(Error::NotFound)?;
    check(packet.until == MonoInstant(70) && packet.absolute_until == Some(absolute_until))?;
    check(packet.bytes == outer && packet.id.source() == &h.source)?;
    let old = packet.id;
    let refusal = h
        .engine
        .dv_try_inbox(&old, |_, origin, _| Err::<(), _>(origin))?
        .err()
        .ok_or(Error::Conflict)?;
    let current = refusal.current;
    check(current != old)?;
    let packet = h.engine.dv_inbox().ok_or(Error::NotFound)?;
    check(
        packet.id == current
            && packet.until == MonoInstant(70)
            && packet.absolute_until == Some(absolute_until),
    )?;
    let refused = h
        .engine
        .dv_finish_incoming(refusal.original)
        .err()
        .ok_or(Error::Conflict)?;
    check(refused.reason == Error::Stale && h.engine.output().is_none())?;
    check(h.engine.dv_drop_inbox(&current)? == IngressEnd::AckQueued)?;
    let Some(Output::Frame { client, bytes }) = h.engine.output() else {
        return Err(Error::NotFound);
    };
    check(client == h.comm && bytes.get(8..16) == Some([2; 8].as_slice()))?;
    check(h.engine.dv_source_debts(&h.source) == 0 && h.engine.buffered_bytes() == 0)
}

#[test]
fn retiring_inbox_stays_owned_until_the_original_communicator_closes() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let outer = message(dv::BOX_TYPE, 4)?;
    let incoming = wire(WireRequest::Incoming {
        flow_control: true,
        flow_id: [3; 8],
        validity: 1_000_000,
        peer: h.carrier.0,
        neighbour: [0; 32],
        message: &outer,
    })?;
    h.engine.receive_dv_at(
        NativeInput {
            source: &h.source,
            owner: &h.comm,
            frame: incoming.as_slice().into(),
            until: MonoInstant(70),
            absolute_until: AbsoluteTime::from_micros(1_000_080),
        },
        times(10),
        &mut h.local,
        &mut h.random,
    )?;
    let original = h.engine.dv_inbox().ok_or(Error::NotReady)?.id;
    check(matches!(
        h.engine
            .dv_drop_native_incoming(&h.source, &h.comm, &incoming, times(10)),
        Err(Error::Conflict)
    ))?;
    let refused = h
        .engine
        .dv_try_inbox(&original, |_, actor, _| Err::<(), _>(actor))?
        .err()
        .ok_or(Error::Conflict)?;
    check(matches!(
        h.engine.dv_drop_inbox(&original),
        Err(Error::Stale)
    ))?;
    check(matches!(
        h.engine.dv_finish_incoming(refused.original),
        Err(Rejected {
            reason: Error::Stale,
            ..
        })
    ))?;
    check(h.engine.output().is_none() && h.engine.buffered_bytes() == outer.len())?;

    h.engine.dv_begin_retire_source(&h.source)?;
    check(h.engine.dv_unadmitted_owner(&h.source) == Some(h.comm.clone()))?;
    check(matches!(
        h.engine.dv_retire_source(&h.source),
        Err(Error::NotReady)
    ))?;
    check(matches!(
        h.engine.dv_discard_inbox_source(&h.source),
        Err(Error::NotReady)
    ))?;
    h.engine.close(&h.comm)?;
    check(h.engine.dv_discard_inbox_source(&h.source)?)?;
    check(h.engine.buffered_bytes() == 0)?;
    check(matches!(
        h.engine.dv_drop_inbox(&refused.current),
        Err(Error::Stale)
    ))?;
    while let Some(output) = h.engine.output() {
        if let Output::Frame { client, bytes } = output {
            check(
                client != h.comm && Frame::decode(&bytes)?.header().message_type().value() != 1203,
            )?;
        }
    }
    h.engine.dv_retire_source(&h.source)
}

#[test]
fn dv_inbox_and_held_track_backing_until_acceptance_or_drop() -> Result<(), Error> {
    use gnunet_client::transport::RECEIVE_PREFIX_LEN;

    for (headroom, tight) in [(0, false), (0, true), (256, false)] {
        let mut h = Harness::new()?;
        h.engine.limits.messages = 1;
        let outer = message(dv::BOX_TYPE, 4)?;
        let incoming = wire(WireRequest::Incoming {
            flow_control: false,
            flow_id: [0; 8],
            validity: 1_000_000,
            peer: h.carrier.0,
            neighbour: [0; 32],
            message: &outer,
        })?;
        // Both frames have more backing than their visible DV bytes require.
        let mut first = FrameBuffer::copy_from(&incoming, headroom)?;
        let mut second = FrameBuffer::copy_from(&incoming, headroom)?;
        let first_backing = first.retained_bytes() - RECEIVE_PREFIX_LEN;
        let second_backing = second.retained_bytes() - RECEIVE_PREFIX_LEN;
        let initial = h.engine.buffered_bytes();
        h.engine.limits.bytes = initial
            + if tight {
                2 * outer.len()
            } else {
                first_backing + second_backing
            };
        let reuse = headroom == 0 && !tight;
        let first_charge = if reuse { first_backing } else { outer.len() };
        let second_charge = if reuse { second_backing } else { outer.len() };

        for frame in [&mut first, &mut second] {
            h.engine.receive_dv_at(
                NativeInput {
                    source: &h.source,
                    owner: &h.comm,
                    frame: frame.input(),
                    until: MonoInstant(70),
                    absolute_until: AbsoluteTime::from_micros(1_000_080),
                },
                times(10),
                &mut h.local,
                &mut h.random,
            )?;
            check(frame.is_empty() == reuse)?;
        }
        let first = h.engine.dv_inbox().ok_or(Error::NotReady)?;
        check(first.bytes == outer && h.engine.held.len() == 1)?;
        let first_address = first.bytes.as_ptr();
        let first = first.id;
        let second_address = h
            .engine
            .held
            .front()
            .ok_or(Error::NotReady)?
            .message
            .bytes()
            .as_ptr();
        let full = initial + first_charge + second_charge;
        check(h.engine.buffered_bytes() == full)?;

        let refusal = h
            .engine
            .dv_try_inbox(&first, |_, _, _| Err::<(), _>(Error::WouldBlock))?
            .err()
            .ok_or(Error::Conflict)?;
        let current = h.engine.dv_inbox().ok_or(Error::NotReady)?;
        check(current.bytes.as_ptr() == first_address && current.id == refusal.current)?;
        check(h.engine.buffered_bytes() == full)?;

        let (original, accepted) = h
            .engine
            .dv_try_inbox(&refusal.current, |_, original, mut input| {
                input
                    .try_retain(first_charge + RECEIVE_PREFIX_LEN)
                    .map(|frame| (original, frame))
            })?
            .map_err(|refused| refused.original)?;
        check(accepted.bytes() == outer && accepted.bytes().as_ptr() == first_address)?;
        check(h.engine.buffered_bytes() == initial + second_charge)?;
        check(
            h.engine
                .dv_finish_incoming(original)
                .map_err(|r| r.reason)?
                == IngressEnd::NoAck,
        )?;

        h.engine.pump_held()?;
        check(h.engine.buffered_bytes() == initial + second_charge && h.engine.held.is_empty())?;
        let second = h.engine.dv_inbox().ok_or(Error::NotReady)?;
        check(second.bytes == outer && second.bytes.as_ptr() == second_address)?;
        check(h.engine.dv_drop_inbox(&second.id)? == IngressEnd::NoAck)?;
        check(h.engine.buffered_bytes() == initial)?;
    }
    Ok(())
}

#[test]
fn raw_native_input_rejects_expired_unbounded_and_replaced_source_before_effects()
-> Result<(), Error> {
    let mut h = Harness::new()?;
    let outer = message(dv::BOX_TYPE, 4)?;
    let bytes = wire(WireRequest::Incoming {
        flow_control: true,
        flow_id: [3; 8],
        validity: 1_000_000,
        peer: h.carrier.0,
        neighbour: [0; 32],
        message: &outer,
    })?;
    for (until, absolute_until) in [
        (10, 1_000_100),
        (u64::MAX, 1_000_100),
        (100, 1_000_010),
        (100, u64::MAX),
    ] {
        check(matches!(
            h.engine.receive_dv_at(
                NativeInput {
                    source: &h.source,
                    owner: &h.comm,
                    frame: bytes.as_slice().into(),
                    until: MonoInstant(until),
                    absolute_until: AbsoluteTime::from_micros(absolute_until),
                },
                times(10),
                &mut h.local,
                &mut h.random,
            ),
            Err(Error::Deadline)
        ))?;
    }
    check(h.engine.dv_source_debts(&h.source) == 0 && h.engine.output().is_none())?;
    h.engine.dv_begin_retire_source(&h.source)?;
    h.engine.dv_retire_source(&h.source)?;
    let replacement = h.engine.dv_attach_source(h.local.identity())?;
    check(matches!(
        h.engine.receive_dv_at(
            NativeInput {
                source: &h.source,
                owner: &h.comm,
                frame: bytes.as_slice().into(),
                until: MonoInstant(100),
                absolute_until: AbsoluteTime::from_micros(1_000_100),
            },
            times(11),
            &mut h.local,
            &mut h.random,
        ),
        Err(Error::Stale)
    ))?;
    check(
        h.engine.monotonic_now() == MonoInstant(10) && h.engine.dv_source_debts(&replacement) == 0,
    )
}

#[test]
fn ordinary_outer_reliable_dv_keeps_original_scheduling_only_bound() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let outer = reliable(&message(dv::BOX_TYPE, 4)?)?;
    h.engine.receive_at(
        &h.comm,
        &wire(WireRequest::Incoming {
            flow_control: false,
            flow_id: [0; 8],
            validity: 1_000_000,
            peer: h.carrier.0,
            neighbour: [0; 32],
            message: &outer,
        })?,
        times(10),
        &mut h.local,
        &mut h.random,
    )?;
    let packet = h.engine.dv_inbox().ok_or(Error::NotFound)?;
    check(
        packet.absolute_until.is_none()
            && packet.until == MonoInstant(10 + crate::fragment::EXPIRY),
    )
}

#[test]
fn native_dv_reassembly_keeps_the_earliest_fragment_deadlines() -> Result<(), Error> {
    let first_absolute = AbsoluteTime::from_micros(1_000_015);
    let first_mono = MonoInstant(20);
    for (completion, arrives_in_time) in [
        (times(12), true),
        (Times::new(MonoInstant(12), first_absolute), false),
        (Times::new(first_mono, times(12).absolute()), false),
    ] {
        let mut h = Harness::new()?;
        let payload = message(dv::BOX_TYPE, 8)?;
        for (offset, arrival, until, absolute_until) in [
            (0, times(10), first_mono, first_absolute),
            (4, completion, MonoInstant(40), times(40).absolute()),
        ] {
            let mut fragment = [0; 36];
            p2p::Fragment {
                offset,
                total: 8,
                ack: [offset as u8; 16],
                message_id: [4; 8],
                body: &payload[usize::from(offset)..usize::from(offset) + 4],
            }
            .encode(&mut fragment)?;
            let bytes = wire(WireRequest::Incoming {
                flow_control: false,
                flow_id: [0; 8],
                validity: 1_000_000,
                peer: h.carrier.0,
                neighbour: [0; 32],
                message: &fragment,
            })?;
            h.engine.receive_dv_at(
                NativeInput {
                    source: &h.source,
                    owner: &h.comm,
                    frame: bytes.as_slice().into(),
                    until,
                    absolute_until,
                },
                arrival,
                &mut h.local,
                &mut h.random,
            )?;
        }
        match h.engine.dv_inbox() {
            Some(packet) => check(
                arrives_in_time
                    && packet.bytes == payload
                    && packet.until == first_mono
                    && packet.absolute_until == Some(first_absolute),
            )?,
            None => check(!arrives_in_time)?,
        }
        check(h.engine.assemblies.is_empty())?;
    }
    Ok(())
}

#[test]
fn boxed_response_preserves_real_signature_nonce_origin_and_original_queue() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let peer = h.remote.identity();
    let valid = response(&mut h.remote, h.challenge, 1_000_000)?;
    let mut bad_signature = valid;
    bad_signature.signature[0] ^= 1;
    check(matches!(
        h.port(peer, &bad_signature.encode(), 10),
        Err(Error::Authentication)
    ))?;
    let mut wrong_nonce = valid;
    wrong_nonce.nonce[0] ^= 1;
    wrong_nonce.signature = h.remote.sign_validation(&Validation::signed_region(
        &wrong_nonce.nonce,
        wrong_nonce.validity,
    ))?;
    check(matches!(
        h.port(peer, &wrong_nonce.encode(), 10),
        Err(Error::Replay)
    ))?;
    let mut wrong_origin = valid;
    wrong_origin.origin = 9;
    check(matches!(
        h.port(peer, &wrong_origin.encode(), 10),
        Err(Error::Replay)
    ))?;
    check(
        h.engine.snapshot().validations == 1 && test_virtual_path(&h.engine, peer, 10).is_none(),
    )?;

    h.engine.receive(
        &h.comm,
        &wire(WireRequest::QueueDown(2, peer.0))?,
        10,
        &mut h.local,
        &mut h.random,
    )?;
    let replacement = add_queue(
        &mut h.engine,
        &h.comm,
        peer,
        3,
        u64::MAX,
        &mut h.local,
        &mut h.random,
    )?;
    check(matches!(
        h.port(peer, &valid.encode(), 10),
        Err(Error::Replay)
    ))?;
    let valid = response(&mut h.remote, replacement, 1_000_000)?;
    check(h.port(peer, &valid.encode(), 10)? == Delivery::Accepted)?;
    check(h.engine.snapshot().validations == 2 && h.engine.snapshot().connected == 2)?;
    check(
        h.engine
            .routes
            .iter()
            .any(|route| route.description.id == 3 && route.valid_until() > 10),
    )?;
    check(test_virtual_path(&h.engine, peer, 10).is_none() && h.payloads()? == 0)
}

#[test]
fn boxed_control_without_reverse_route_does_not_authorize_core_payload() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let peer = h.remote.identity();
    let flow = Flow {
        sequence: 1,
        inbound_window: p2p::DEFAULT_WINDOW,
        outbound_sent: 0,
        outbound_window: p2p::DEFAULT_WINDOW,
        sender_time: 12,
        rtt: 0,
        sync_ready: false,
    }
    .encode();
    check(h.port(peer, &flow, 12)? == Delivery::Accepted)?;
    let mut ack = [0; 32];
    p2p::encode_acknowledgements(1, &[(0, [8; 16])], &mut ack)?;
    check(h.port(peer, &ack, 12)? == Delivery::Accepted)?;
    check(h.port(h.carrier, &flow, 12)? == Delivery::Accepted)?;
    check(h.port(peer, &reliable(&flow)?, 12)? == Delivery::Accepted)?;
    check(
        h.engine
            .peers
            .find(peer)
            .is_some_and(|row| row.remote_time == 12 && !row.is_connected()),
    )?;
    check(test_virtual_path(&h.engine, peer, 12).is_none())?;
    let payload = message(64, 4)?;
    check(matches!(h.port(peer, &payload, 12), Err(Error::NotReady)))?;
    check(matches!(
        h.port(peer, &reliable(&payload)?, 12),
        Err(Error::NotReady)
    ))?;
    check(matches!(
        h.port(peer, &h.challenge.encode(), 12),
        Err(Error::Unsupported)
    ))?;
    check(matches!(
        h.port(peer, &reliable(&h.challenge.encode())?, 12),
        Err(Error::Unsupported)
    ))?;
    check(h.payloads()? == 0)?;
    // A currently validated direct route needs no duplicate DV virtual entry.
    check(h.port(h.carrier, &payload, 12)? == Delivery::Accepted)?;
    check(h.payloads()? == 1)
}

#[test]
fn expired_routes_block_reliable_and_completed_fragment_payloads() -> Result<(), Error> {
    let mut h = Harness::new()?;
    let peer = h.remote.identity();
    let valid = response(&mut h.remote, h.challenge, 10)?.encode();
    check(h.port(peer, &valid, 10)? == Delivery::Accepted)?;
    let payload = message(64, 8)?;
    let mut first = [0; 36];
    p2p::Fragment {
        offset: 0,
        total: 8,
        ack: [1; 16],
        message_id: [4; 8],
        body: &payload[..4],
    }
    .encode(&mut first)?;
    check(h.port(peer, &first, 11)? == Delivery::Accepted)?;
    let mut last = [0; 36];
    p2p::Fragment {
        offset: 4,
        total: 8,
        ack: [2; 16],
        message_id: [4; 8],
        body: &payload[4..],
    }
    .encode(&mut last)?;
    // No maintenance tick has refreshed this old connected bool: the final
    // delivery boundary must check the actual route expiration itself.
    check(h.engine.peers.find(peer).is_some_and(Peer::is_connected))?;
    check(matches!(h.port(peer, &last, 21), Err(Error::NotReady)))?;
    check(h.engine.assemblies.is_empty())?;
    check(matches!(
        h.port(peer, &reliable(&payload)?, 21),
        Err(Error::NotReady)
    ))?;
    check(matches!(h.port(peer, &payload, 21), Err(Error::NotReady)))?;
    check(h.payloads()? == 0)?;

    let virtual_peer = PeerId([4; 32]);
    let _path = h.engine.dv_install_path(
        &h.source,
        virtual_peer,
        test_box_mtu(128)?,
        Duration(2),
        times(21),
    )?;
    check(matches!(
        h.port(virtual_peer, &payload, 24),
        Err(Error::NotReady)
    ))?;
    check(h.payloads()? == 0)
}

#[test]
fn blocked_box_delivery_reuses_the_grant_or_assembly_without_replaying_the_outer_packet()
-> Result<(), Error> {
    for (fragmented, backed) in [(true, true), (false, true), (false, false)] {
        let mut h = Harness::new()?;
        let peer = h.carrier;
        let primer = message(64, 4)?;
        for now in 11..15 {
            check(h.port(peer, &primer, now)? == Delivery::Accepted)?;
        }
        check(h.payloads()? == 4)?;

        let payload = message(64, 1024)?;
        let wire = if fragmented {
            let mut fragment = vec![0; p2p::FRAGMENT_HEADER_LEN + 512];
            let first = p2p::Fragment {
                offset: 0,
                total: 1024,
                ack: [2; 16],
                message_id: [4; 8],
                body: &payload[..512],
            };
            first.encode(&mut fragment)?;
            check(h.port(peer, &fragment, 15)? == Delivery::Accepted)?;
            p2p::Fragment {
                offset: 512,
                ack: [3; 16],
                body: &payload[512..],
                ..first
            }
            .encode(&mut fragment)?;
            fragment
        } else {
            reliable(&payload)?
        };
        let mut outer = FrameBuffer::copy_from(&wire, dv::BOX_PREFIX + dv::PAYLOAD_PREFIX)?;
        let original_address = outer.as_ptr().wrapping_add(p2p::RELIABLE_HEADER_LEN);
        let original_capacity = outer.retained_bytes();

        let original = h.admit_port(16)?;
        let id = original.id();
        let index = h.engine.dv_ingress_id(&id)?;
        let initial_acks = h.engine.snapshot().pending_fragment_acks;
        let initial_bytes = h.engine.buffered_other;
        let mut address = (!fragmented && backed).then_some(original_address);
        for now in 16..18 {
            check(matches!(
                h.engine.dv_deliver(
                    &id,
                    peer,
                    offer(&mut outer, backed),
                    times(now),
                    &mut h.local
                ),
                Err(Error::WouldBlock)
            ))?;
            match &h.engine.dv_bridge.ingresses[index].state {
                IngressState::Active(Dispatch::Assembly(body)) if fragmented => {
                    check(body.bytes() == payload)?;
                    let address = address.get_or_insert(body.bytes().as_ptr());
                    check(*address == body.bytes().as_ptr())?;
                    check(h.engine.buffered_other == initial_bytes + payload.len())?;
                }
                IngressState::Active(Dispatch::Reliable) if !fragmented => {
                    check(h.engine.buffered_other == initial_bytes)?;
                }
                _ => return Err(Error::Conflict),
            }
            check(outer.bytes() == wire && outer.retained_bytes() == original_capacity)?;
            let snapshot = h.engine.snapshot();
            check(
                snapshot.reassemblies == 0 && snapshot.pending_fragment_acks == initial_acks + 1,
            )?;
        }

        let mut grant = [0; gnunet_client::transport::SEND_PREFIX_LEN];
        CoreRequest::ReceiveContinue { peer, increase: 1 }.encode(&mut grant)?;
        h.engine
            .receive_at(&h.core, &grant, times(18), &mut h.local, &mut h.random)?;
        let acks = h.engine.snapshot().pending_fragment_acks;
        check(
            h.engine.dv_deliver(
                &id,
                peer,
                offer(&mut outer, backed),
                times(18),
                &mut h.local,
            )? == Delivery::Accepted,
        )?;
        check(outer.is_empty() == (!fragmented && backed))?;
        check(h.engine.snapshot().pending_fragment_acks == acks)?;
        check(
            h.engine.dv_deliver(
                &id,
                peer,
                offer(&mut outer, backed),
                times(18),
                &mut h.local,
            )? == Delivery::AlreadyAccepted,
        )?;

        let mut deliveries = 0;
        while let Some(output) = h.engine.output() {
            if let Output::Frame { client, bytes } = output
                && client == h.core
                && let CoreResponse::Received {
                    peer: sender,
                    message,
                } = CoreResponse::decode(&bytes)?
            {
                check(sender == peer && message == payload)?;
                match address {
                    Some(expected) => check(message.as_ptr() == expected)?,
                    None => check(message.as_ptr() != original_address)?,
                }
                deliveries += 1;
            }
        }
        check(deliveries == 1)?;
        h.engine
            .dv_finish_incoming(original)
            .map_err(|refused| refused.reason)?;
    }
    Ok(())
}

#[test]
fn core_accounts_for_the_transferred_capacity_and_copies_when_only_payload_fits()
-> Result<(), Error> {
    use gnunet_client::transport::RECEIVE_PREFIX_LEN;

    for tight in [false, true] {
        let mut h = Harness::new()?;
        let peer = h.carrier;
        let mut frame = FrameBuffer::copy_from(&message(64, 512)?, 256)?;
        let length = frame.len();
        let capacity = frame.retained_bytes();
        let original = h.admit_port(11)?;
        let initial = h.engine.buffered_other;
        if tight {
            h.engine.limits.bytes = h.engine.buffered_bytes() + length;
        }
        check(
            h.engine
                .dv_deliver(&original.id(), peer, frame.input(), times(11), &mut h.local)?
                == Delivery::Accepted,
        )?;
        check(frame.is_empty() != tight)?;
        let p = h.engine.peers.position(peer).ok_or(Error::NotFound)?;
        let charge = if tight {
            length
        } else {
            capacity - RECEIVE_PREFIX_LEN
        };
        check(h.engine.buffered_other == initial + charge)?;
        check(h.engine.peers[p].inbound_used == length as u64)?;
        h.engine.grant_receive_window(p, &h.core, 1)?;
        check(
            h.engine.peers[p].inbound_released == length as u64
                && h.engine.buffered_other == initial,
        )?;
        check(h.payloads()? == 1)?;
        h.engine
            .dv_finish_incoming(original)
            .map_err(|refused| refused.reason)?;
    }
    Ok(())
}

#[test]
fn restored_credit_preserves_successfully_validated_route_schedule() -> Result<(), Error> {
    let mut h = Harness::with_target_credit(1)?;
    let peer = h.remote.identity();
    // The actual initial challenge used the queue's only packet grant. Its
    // genuine signed response validates this route for the ordinary four hours.
    check(
        h.engine.routes.iter().any(|route| {
            route.description.peer == peer && !route.unlimited && route.available == 0
        }),
    )?;
    let signed = response(&mut h.remote, h.challenge, p2p::VALIDATION_INTERVAL)?.encode();
    check(h.port(peer, &signed, 10)? == Delivery::Accepted)?;
    let route = h
        .engine
        .routes
        .iter()
        .find(|route| route.description.peer == peer)
        .ok_or(Error::NotFound)?;
    let next = route.challenge_next;
    let monitor = route.monitor_next_validation;
    check(!route.challenge_pending && route.valid_until() > 10 + RETRY && next > 10 + RETRY)?;

    h.engine.receive_at(
        &h.comm,
        &wire(WireRequest::QueueUpdate(WireQueue {
            id: 2,
            peer: peer.0,
            network: 1,
            mtu: 1024,
            length: 1,
            priority: 0,
            status: 0,
        }))?,
        times(11),
        &mut h.local,
        &mut h.random,
    )?;
    let route = h
        .engine
        .routes
        .iter()
        .find(|route| route.description.peer == peer)
        .ok_or(Error::NotFound)?;
    check(route.challenge_next == next && route.monitor_next_validation == monitor)?;

    h.engine.tick_at(times(10 + RETRY), &mut h.random)?;
    while let Some(output) = h.engine.output() {
        if let Output::Frame { bytes, .. } = output
            && Frame::decode(&bytes)?.header().message_type().value() == 1209
            && bytes.get(16..48) == Some(peer.0.as_slice())
        {
            check(
                Frame::decode(bytes.get(48..).ok_or(Error::Truncated)?)?
                    .header()
                    .message_type()
                    .value()
                    != 1303,
            )?;
        }
    }
    let route = h
        .engine
        .routes
        .iter()
        .find(|route| route.description.peer == peer)
        .ok_or(Error::NotFound)?;
    check(
        !route.challenge_pending
            && route.challenge_next == next
            && route.monitor_next_validation == monitor,
    )
}
