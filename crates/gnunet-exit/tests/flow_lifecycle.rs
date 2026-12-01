//! Exercising timers and physical debts through the public EXIT engine.
#![cfg(feature = "alloc")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Test the externally observed scheduling and retirement contract"
)]
use gnunet_exit::{
    Address, AfProfile, Family, PeerProfiles,
    engine::{Config, Effect, Engine, Input, InputBatch, Limits, Target, Tun},
    nat::{Entropy, Pool},
    policy::{InternetRules, Policy, Prefix},
};
use gnunet_types::{Error, MonoInstant};
use gnunet_vpn::packet;
use gnunet_wire::official::vpn::PeerMessage;
use std::num::NonZeroUsize;

fn engine(quarantine: u64) -> Result<Engine<'static>, Error> {
    Engine::new(
        Config {
            policy: Policy {
                ipv4: true,
                ipv6: false,
                rules: InternetRules::Ordered {
                    rules: &[],
                    default_allow: true,
                },
            },
            ipv4: Some(Pool {
                subnet: Prefix {
                    address: Address::V4([10, 0, 0, 1]),
                    bits: 32,
                },
            }),
            ipv6: None,
            services: &[],
            dns: false,
            peer_profiles: &PeerProfiles::LINUX,
        },
        Limits {
            flows: 2,
            input_lifetime: 5,
            idle: 100,
            quarantine,
            ..Limits::default()
        },
    )
}

struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::EntropyUnavailable)
    }
}

fn udp(port: u16, out: &mut [u8]) -> Result<usize, Error> {
    PeerMessage::UdpInternet {
        address: Address::V4([203, 0, 113, 9]),
        source: port,
        destination: 53,
        payload: b"original",
    }
    .encode_with_profile(out, AfProfile::LINUX)
}

fn process_inner(
    engine: &mut Engine<'_>,
    tun: &Tun,
    batch: &InputBatch,
    port: u16,
    now: u64,
) -> Result<Input, Error> {
    let mut bytes = [0; 32];
    let len = udp(port, &mut bytes)?;
    let input = engine.receive_batched(batch, &bytes[..len], MonoInstant(now), &mut NoEntropy)?;
    let write = engine.tun_output().ok_or(Error::NotReady)?.write;
    engine.tun_written(tun, &write)?;
    let Some(Effect::Processed {
        input: completed, ..
    }) = engine.effect()
    else {
        return Err(Error::NotReady);
    };
    assert_eq!(completed, input);
    engine.processing_batched(batch, &completed)?;
    Ok(input)
}

#[test]
fn batched_and_leased_debts_gate_reuse_without_expiring_another_flow() -> Result<(), Error> {
    let mut engine = engine(10)?;
    let source = engine.attached()?;
    let tun = engine.tun_attached(0)?;
    let target = Target::Internet(Family::V4);
    let original = engine.accept(&source, [1; 32], target, MonoInstant(10))?;
    let other = engine.accept(&source, [2; 32], target, MonoInstant(10))?;
    let three = NonZeroUsize::new(3).ok_or(Error::InvalidInput)?;
    let batch = engine.begin_batch(&original, three, MonoInstant(10))?;
    let first = process_inner(&mut engine, &tun, &batch, 4001, 10)?;
    let second = process_inner(&mut engine, &tun, &batch, 4001, 12)?;
    assert_eq!(engine.batch_acknowledged(&batch), Err(Error::NotReady));

    let mut bytes = [0; 32];
    let len = udp(4001, &mut bytes)?;
    let pending = engine.receive_batched(&batch, &bytes[..len], MonoInstant(13), &mut NoEntropy)?;
    let write = engine.tun_output().ok_or(Error::NotReady)?.write;
    let len = udp(4002, &mut bytes)?;
    let other_input = engine.receive(&other, &bytes[..len], MonoInstant(16), &mut NoEntropy)?;

    assert_eq!(engine.next_deadline(), Some(MonoInstant(15)));
    engine.advance(MonoInstant(16))?;
    assert!(engine.info(&original)?.closing);
    assert!(!engine.info(&other)?.closing);
    assert_eq!(engine.next_deadline(), Some(MonoInstant(21)));
    engine.closed(&original)?;
    assert!(engine.next_closed().is_none());
    assert_eq!(engine.acknowledged(&pending), Err(Error::Stale));

    engine.tun_written(&tun, &write)?;
    let out = engine.tun_output().ok_or(Error::NotReady)?;
    assert_eq!(out.flow, other);
    let other_write = out.write;
    engine.tun_written(&tun, &other_write)?;
    let Some(Effect::Processed { input, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(input, other_input);
    engine.acknowledged(&input)?;

    assert!(engine.next_closed().is_none());
    engine.batch_retired(&batch)?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(16)));
    engine.advance(MonoInstant(17))?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(116)));
    let closed = engine.next_closed().ok_or(Error::NotReady)?;
    assert_eq!(closed.flow, original);
    assert_eq!(closed.failure, Some(Error::Deadline));
    assert_eq!(engine.next_deadline(), Some(MonoInstant(27)));
    engine.advance(MonoInstant(27))?;

    let replacement = engine.accept(&source, [3; 32], target, MonoInstant(27))?;
    let replacement_batch = engine.begin_batch(&replacement, NonZeroUsize::MIN, MonoInstant(27))?;
    let _input = process_inner(&mut engine, &tun, &replacement_batch, 4001, 27)?;
    assert_eq!(engine.batch_acknowledged(&batch), Err(Error::Stale));
    assert_eq!(engine.acknowledged(&first), Err(Error::Stale));
    assert_eq!(engine.processing_retired(&second), Err(Error::Stale));
    assert_eq!(engine.close(&original), Err(Error::Stale));
    assert_eq!(engine.tun_written(&tun, &write), Err(Error::Stale));
    engine.batch_acknowledged(&replacement_batch)?;
    assert_eq!(engine.info(&other)?.peer, [2; 32]);
    assert_eq!(engine.info(&replacement)?.peer, [3; 32]);
    Ok(())
}

#[test]
fn earlier_batch_expires_behind_a_later_tun_write() -> Result<(), Error> {
    let mut engine = engine(10)?;
    let source = engine.attached()?;
    let tun = engine.tun_attached(0)?;
    let target = Target::Internet(Family::V4);
    let earlier = engine.accept(&source, [1; 32], target, MonoInstant(10))?;
    let later = engine.accept(&source, [2; 32], target, MonoInstant(10))?;
    let old = engine.begin_batch(&earlier, NonZeroUsize::MIN, MonoInstant(10))?;
    let new = engine.begin_batch(&later, NonZeroUsize::MIN, MonoInstant(12))?;
    let mut bytes = [0; 32];
    let n = udp(4002, &mut bytes)?;
    let input = engine.receive_batched(&new, &bytes[..n], MonoInstant(12), &mut NoEntropy)?;
    let held = engine.tun_output().ok_or(Error::NotReady)?;
    assert_eq!(held.expires, MonoInstant(17));
    let write = held.write;
    let n = udp(4001, &mut bytes)?;
    engine.receive_batched(&old, &bytes[..n], MonoInstant(13), &mut NoEntropy)?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(15)));
    engine.advance(MonoInstant(15))?;
    assert!(engine.info(&earlier)?.closing);
    assert!(!engine.info(&later)?.closing);
    assert_eq!(engine.next_deadline(), Some(MonoInstant(17)));
    assert_eq!(engine.tun_output().ok_or(Error::NotReady)?.write, write);
    engine.tun_written(&tun, &write)?;
    assert!(
        engine.tun_output().is_none(),
        "the expired tail never writes"
    );

    engine.closed(&earlier)?;
    engine.batch_retired(&old)?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(15)));
    let Some(Effect::Processed { input: actual, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(actual, input);
    engine.processing_batched(&new, &actual)?;
    engine.batch_acknowledged(&new)?;
    engine.advance(MonoInstant(16))?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, earlier);
    assert_eq!(engine.next_deadline(), Some(MonoInstant(26)));
    engine.advance(MonoInstant(26))?;
    assert_eq!(engine.info(&earlier).err(), Some(Error::Stale));
    assert_eq!(engine.next_deadline(), Some(MonoInstant(112)));
    Ok(())
}

#[test]
fn the_last_flow_wakes_quarantine_without_spinning_before_the_close_event() -> Result<(), Error> {
    let mut engine = engine(0)?;
    let source = engine.attached()?;
    let flow = engine.accept(
        &source,
        [1; 32],
        Target::Internet(Family::V4),
        MonoInstant(1),
    )?;
    engine.closed(&flow)?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(1)));
    engine.advance(MonoInstant(2))?;
    assert_eq!(engine.next_deadline(), None);
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, flow);
    assert_eq!(engine.next_deadline(), Some(MonoInstant(2)));
    engine.advance(MonoInstant(2))?;
    assert_eq!(engine.info(&flow).err(), Some(Error::Stale));
    assert_eq!(engine.next_deadline(), None);
    Ok(())
}

#[test]
fn indexed_tuple_outlives_peer_output_and_quarantine_then_routes_to_the_new_owner()
-> Result<(), Error> {
    let mut engine = engine(10)?;
    let source = engine.attached()?;
    let tun = engine.tun_attached(0)?;
    let target = Target::Internet(Family::V4);
    let original = engine.accept(&source, [1; 32], target, MonoInstant(10))?;
    let batch = engine.begin_batch(&original, NonZeroUsize::MIN, MonoInstant(10))?;
    let _input = process_inner(&mut engine, &tun, &batch, 4001, 10)?;
    engine.batch_acknowledged(&batch)?;
    let tuple = engine.info(&original)?.tuple.ok_or(Error::NotReady)?;
    let mut segment = [0; 9];
    segment[..2].copy_from_slice(&tuple.remote.port.to_be_bytes());
    segment[2..4].copy_from_slice(&tuple.local.port.to_be_bytes());
    segment[8] = 42;
    let mut reply = [0; 64];
    let len = packet::build(
        tuple.remote.address,
        tuple.local.address,
        tuple.protocol.number(),
        &segment,
        &mut reply,
    )?;
    assert_eq!(
        engine.from_tun(&tun, &reply[..len], MonoInstant(11))?,
        original
    );
    let write = engine.peer_output().ok_or(Error::NotReady)?.write;
    let submitted = engine.submit_peer(&source, &write, Ok)?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(16)));
    engine.advance(MonoInstant(16))?;
    engine.closed(&original)?;
    assert!(engine.next_closed().is_none());
    assert_eq!(
        engine.from_tun(&tun, &reply[..len], MonoInstant(16)),
        Err(Error::NotFound)
    );
    drop(submitted);
    engine.peer_written(&source, &write)?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, original);
    engine.advance(MonoInstant(17))?;
    assert_eq!(engine.next_deadline(), Some(MonoInstant(27)));

    let colliding = engine.accept(&source, [2; 32], target, MonoInstant(18))?;
    let mut bytes = [0; 32];
    let request_len = udp(tuple.local.port, &mut bytes)?;
    assert_eq!(
        engine.receive(
            &colliding,
            &bytes[..request_len],
            MonoInstant(18),
            &mut NoEntropy
        ),
        Err(Error::Capacity),
    );
    assert!(engine.info(&colliding)?.tuple.is_none());
    assert!(engine.tun_output().is_none());
    engine.advance(MonoInstant(27))?;

    let replacement = engine.accept(&source, [3; 32], target, MonoInstant(27))?;
    let batch = engine.begin_batch(&replacement, NonZeroUsize::MIN, MonoInstant(27))?;
    let _input = process_inner(&mut engine, &tun, &batch, 4001, 27)?;
    engine.batch_acknowledged(&batch)?;
    assert_eq!(engine.info(&replacement)?.tuple, Some(tuple));
    assert_eq!(
        engine.from_tun(&tun, &reply[..len], MonoInstant(28))?,
        replacement
    );
    assert_eq!(
        engine.peer_output().ok_or(Error::NotReady)?.flow,
        replacement
    );
    Ok(())
}
