//! DNS egress retains the original job under shared output pressure.

#![cfg(feature = "alloc")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert the retained output and decoded DNS response at each admission boundary"
)]

use gnunet_exit::{
    PeerProfiles,
    engine::{Config, Dns, Effect, Engine, Flow, Input, Limits, Target},
    nat::Entropy,
    policy::{InternetRules, Policy},
};
use gnunet_types::{Error, MonoInstant, Rejected};
use gnunet_wire::official::{cadet::DATA_PREFIX, vpn::PeerMessage};

const QUESTION: &[u8] = b"\x03www\x07example\x03org\x00\x00\x01\x00\x01";
const ANSWER: &[u8] = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";

struct Counter(u16);

impl Entropy for Counter {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0 = self.0.checked_add(1).ok_or(Error::Overflow)?;
        bytes.copy_from_slice(&self.0.to_be_bytes());
        Ok(())
    }
}

fn engine(limits: Limits) -> Result<Engine<'static>, Error> {
    Engine::new(
        Config {
            policy: Policy {
                ipv4: false,
                ipv6: false,
                rules: InternetRules::Ordered {
                    rules: &[],
                    default_allow: false,
                },
            },
            ipv4: None,
            ipv6: None,
            services: &[],
            dns: true,
            peer_profiles: &PeerProfiles::NATIVE,
        },
        limits,
    )
}

fn receive_query(
    engine: &mut Engine<'_>,
    flow: &Flow,
    client_id: [u8; 2],
    now: MonoInstant,
    entropy: &mut impl Entropy,
) -> Result<Input, Error> {
    let mut query = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    query[..2].copy_from_slice(&client_id);
    query.extend_from_slice(QUESTION);
    let message = PeerMessage::Dns {
        reply: false,
        packet: &query,
    };
    let mut wire = vec![0; message.encoded_len()?];
    message.encode(&mut wire)?;
    engine.receive(flow, &wire, now, entropy)
}

fn reply_for(
    engine: &mut Engine<'_>,
    flow: &Flow,
    client_id: [u8; 2],
    entropy: &mut Counter,
) -> Result<(Dns, Vec<u8>), Error> {
    receive_query(engine, flow, client_id, MonoInstant(2), entropy)?;
    let Some(Effect::DnsQuery { job, packet, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    let mut response = packet.to_vec();
    response[2] |= 0x80;
    response[7] = 1;
    response.extend_from_slice(ANSWER);
    engine.dns_admitted(&job)?;
    engine.dns_written(&job)?;
    let Some(Effect::Processed { input, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    engine.acknowledged(&input)?;
    Ok((job, response))
}

#[test]
fn a_blocked_dns_reply_keeps_its_job_until_the_original_response_is_queued() -> Result<(), Error> {
    const FIRST_ID: [u8; 2] = [0x12, 0x34];
    const SECOND_ID: [u8; 2] = [0x12, 0x35];
    let inner_bytes = PeerMessage::Dns {
        reply: true,
        packet: &[0; 12 + QUESTION.len() + ANSWER.len()],
    }
    .encoded_len()?;
    // The second limit would fit two inner frames without their envelopes.
    for (output_frames, output_bytes) in [(1, 4096), (2, 2 * inner_bytes)] {
        let mut engine = engine(Limits {
            output_frames,
            output_bytes,
            ..Limits::default()
        })?;
        let source = engine.attached()?;
        let first = engine.accept(&source, [1; 32], Target::Dns, MonoInstant(1))?;
        let second = engine.accept(&source, [2; 32], Target::Dns, MonoInstant(1))?;
        let mut entropy = Counter(0);
        let (a, a_reply) = reply_for(&mut engine, &first, FIRST_ID, &mut entropy)?;
        let (b, b_reply) = reply_for(&mut engine, &second, SECOND_ID, &mut entropy)?;

        assert_eq!(engine.dns_reply(&a, &a_reply, MonoInstant(3))?, first);
        let before = engine.peer_output().ok_or(Error::NotReady)?;
        let first_write = before.write;
        let expires = before.expires;
        let original = before.bytes.as_ptr();
        assert_eq!(
            engine.dns_reply(&b, &b_reply, MonoInstant(4)),
            Err(Error::WouldBlock)
        );
        assert_eq!(engine.dns_query(&b)?[..2], b_reply[..2]);
        assert_eq!(
            engine.submit_peer::<()>(&source, &first_write, |frame| Err(Rejected {
                value: frame,
                reason: Error::WouldBlock,
            })),
            Err(Error::WouldBlock)
        );
        let held = engine.peer_output().ok_or(Error::NotReady)?;
        assert_eq!(held.write, first_write);
        assert_eq!(held.expires, expires);
        assert_eq!(held.bytes.as_ptr(), original);
        assert!(matches!(
            PeerMessage::decode(held.bytes)?,
            PeerMessage::Dns { reply: true, packet }
                if packet[..2] == FIRST_ID && packet[2..] == a_reply[2..]
        ));
        let submitted = engine.submit_peer(&source, &first_write, Ok)?;
        assert_eq!(submitted.as_ptr(), original);
        assert_eq!(submitted.retained_bytes(), inner_bytes + DATA_PREFIX);
        assert!(engine.peer_output().is_none());
        assert_eq!(
            engine.submit_peer(&source, &first_write, |_| Ok(())),
            Err(Error::Stale)
        );
        assert_eq!(
            engine.peer_ended(&first, Some(&first_write)),
            Err(Error::Stale)
        );
        engine.peer_ended(&first, None)?;
        assert_eq!(
            engine.dns_reply(&b, &b_reply, MonoInstant(4)),
            Err(Error::WouldBlock)
        );
        drop(submitted);
        engine.peer_written(&source, &first_write)?;

        assert_eq!(engine.dns_reply(&b, &b_reply, MonoInstant(5))?, second);
        let output = engine.peer_output().ok_or(Error::NotReady)?;
        assert_eq!(output.flow, second);
        assert!(matches!(
            PeerMessage::decode(output.bytes)?,
            PeerMessage::Dns { reply: true, packet }
                if packet[..2] == SECOND_ID && packet[2..] == b_reply[2..]
        ));
        let write = output.write;
        assert_eq!(
            engine.dns_reply(&b, &b_reply, MonoInstant(6)),
            Err(Error::Stale)
        );
        drop(engine.submit_peer(&source, &write, Ok)?);
        engine.source_lost(&source)?;
        assert_eq!(engine.peer_written(&source, &write), Err(Error::Stale));
        assert!(engine.peer_output().is_none());
        assert!(engine.is_quiescent());
    }
    Ok(())
}

#[test]
fn close_and_dns_cancel_keep_the_slot_until_both_original_debts_settle() -> Result<(), Error> {
    let mut engine = engine(Limits {
        flows: 2,
        quarantine: 0,
        ..Limits::default()
    })?;
    let source = engine.attached()?;
    let original = engine.accept(&source, [1; 32], Target::Dns, MonoInstant(1))?;
    let other = engine.accept(&source, [2; 32], Target::Dns, MonoInstant(1))?;
    let mut entropy = Counter(0);
    let input = receive_query(&mut engine, &original, [0, 1], MonoInstant(2), &mut entropy)?;
    let Some(Effect::DnsQuery { job, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    engine.dns_admitted(&job)?;
    engine.dns_written(&job)?;
    assert!(
        matches!(engine.effect(), Some(Effect::Processed { input: ready, .. }) if ready == input)
    );

    engine.close(&original)?;
    assert!(matches!(engine.effect(), Some(Effect::Close { flow }) if flow == original));
    assert!(matches!(engine.effect(), Some(Effect::DnsCancel { job: cancel }) if cancel == job));
    assert!(engine.effect().is_none());
    engine.closed(&original)?;
    assert!(engine.next_closed().is_none());
    engine.dns_retired(&job, None)?;
    assert!(engine.next_closed().is_none());
    engine.processing_retired(&input)?;
    let closed = engine.next_closed().ok_or(Error::NotReady)?;
    assert_eq!(closed.flow, original);
    assert_eq!(closed.failure, None);
    assert!(engine.next_closed().is_none());

    engine.advance(MonoInstant(3))?;
    assert_eq!(engine.close(&original), Err(Error::Stale));
    assert_eq!(engine.dns_retired(&job, None), Err(Error::Stale));
    let replacement = engine.accept(&source, [3; 32], Target::Dns, MonoInstant(3))?;
    receive_query(&mut engine, &other, [0, 2], MonoInstant(3), &mut entropy)?;
    receive_query(
        &mut engine,
        &replacement,
        [0, 3],
        MonoInstant(3),
        &mut entropy,
    )?;
    assert!(matches!(engine.effect(), Some(Effect::DnsQuery { flow, .. }) if flow == replacement));
    assert!(matches!(engine.effect(), Some(Effect::DnsQuery { flow, .. }) if flow == other));
    assert!(engine.effect().is_none());
    assert!(engine.next_closed().is_none());
    Ok(())
}

#[test]
fn source_loss_releases_only_dns_ids_that_have_no_external_debt() -> Result<(), Error> {
    struct FixedId(u16, u16);
    impl Entropy for FixedId {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
            self.1 += 1;
            bytes.copy_from_slice(&self.0.to_be_bytes());
            Ok(())
        }
    }

    let mut engine = engine(Limits {
        flows: 5,
        entropy_draws: 2,
        quarantine: 0,
        ..Limits::default()
    })?;
    let source = engine.attached()?;
    let issued = engine.accept(&source, [1; 32], Target::Dns, MonoInstant(1))?;
    let pending = engine.accept(&source, [2; 32], Target::Dns, MonoInstant(1))?;
    let mut first_id = FixedId(0, 0);
    let mut second_id = FixedId(u16::MAX, 0);
    receive_query(&mut engine, &issued, [0, 1], MonoInstant(2), &mut first_id)?;
    let Some(Effect::DnsQuery { job, packet, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(packet[..2], [0, 0]);
    engine.dns_admitted(&job)?;
    receive_query(
        &mut engine,
        &pending,
        [0, 2],
        MonoInstant(2),
        &mut second_id,
    )?;
    engine.source_lost(&source)?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, pending);
    assert!(engine.next_closed().is_none());
    assert!(matches!(engine.effect(), Some(Effect::DnsCancel { job: cancel }) if cancel == job));
    assert!(engine.effect().is_none());

    let source = engine.attached()?;
    let colliding = engine.accept(&source, [3; 32], Target::Dns, MonoInstant(3))?;
    assert_eq!(
        receive_query(
            &mut engine,
            &colliding,
            [0, 3],
            MonoInstant(3),
            &mut first_id,
        ),
        Err(Error::Capacity),
    );
    assert_eq!(
        first_id.1, 3,
        "the two collision retries use caller entropy"
    );
    engine.closed(&colliding)?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, colliding);

    let fresh = engine.accept(&source, [4; 32], Target::Dns, MonoInstant(3))?;
    receive_query(&mut engine, &fresh, [0, 4], MonoInstant(3), &mut second_id)?;
    assert!(
        matches!(engine.effect(), Some(Effect::DnsQuery { flow, packet, .. })
        if flow == fresh && packet[..2] == [0xff, 0xff])
    );

    // A real write may complete after cancellation, but it cannot issue a
    // processing receipt for the detached source or free the transaction ID.
    engine.dns_written(&job)?;
    assert!(engine.effect().is_none());
    assert!(engine.next_closed().is_none());
    engine.dns_retired(&job, None)?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, issued);

    engine.advance(MonoInstant(4))?;
    assert_eq!(engine.info(&issued).err(), Some(Error::Stale));
    let replacement = engine.accept(&source, [5; 32], Target::Dns, MonoInstant(4))?;
    receive_query(
        &mut engine,
        &replacement,
        [0, 5],
        MonoInstant(4),
        &mut first_id,
    )?;
    let Some(Effect::DnsQuery {
        flow,
        job: new_job,
        packet,
        ..
    }) = engine.effect()
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(flow, replacement);
    assert_eq!(packet[..2], [0, 0]);
    assert_eq!(engine.dns_admitted(&job), Err(Error::Stale));
    assert_eq!(engine.dns_written(&job), Err(Error::Stale));
    assert_eq!(engine.dns_retired(&job, None), Err(Error::Stale));
    assert_eq!(engine.dns_query(&new_job)?[..2], [0, 0]);
    Ok(())
}
