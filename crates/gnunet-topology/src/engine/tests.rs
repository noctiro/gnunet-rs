#![expect(
    clippy::panic_in_result_fn,
    reason = "Policy assertions with fallible bounded setup"
)]

use super::*;
use alloc::vec;

// Use a marker for already-accepted bytes to test policy independently of I/O
// and signature verification.
fn hello(engine: &mut Engine, source: &Node, now: u64) -> Result<(), Error> {
    engine.install_hello(
        source,
        HelloRow {
            bytes: vec![0],
            expiration: 10_000,
            addresses: 1,
            suppression_until: now + engine.limits.repeat_interval,
        },
    )?;
    engine.bytes = engine
        .peers
        .values()
        .filter_map(|row| row.hello.as_ref())
        .map(|hello| hello.bytes.len())
        .sum();
    Ok(())
}

fn candidate(engine: &mut Engine, now: u64) -> Result<Gossip, Error> {
    Ok(engine.advertisement(now)?.ok_or(Error::NotReady)?.job)
}

#[test]
fn late_write_does_not_suppress_a_hello_relearned_after_removal() -> Result<(), Error> {
    let mut engine = Engine::new(
        Limits {
            peers: 3,
            target: 2,
            advertisement_interval: 5,
            repeat_interval: 100,
            ..Limits::default()
        },
        10,
    )?;
    engine.set_local([4; 32], 10);
    let source = engine.ensure([1; 32])?;
    engine.connected([2; 32], 10)?;
    engine.connected([3; 32], 10)?;
    hello(&mut engine, &source, 10)?;

    let first = candidate(&mut engine, 10)?;
    engine.gossip_queued(&first)?;
    engine.gossip_finished(&first, true, 10)?;
    let old = candidate(&mut engine, 11)?;
    engine.gossip_queued(&old)?;

    engine.remove_hello([1; 32], 12);
    engine.expire(12);
    assert_eq!(engine.find([1; 32]).as_ref(), Some(&source));
    hello(&mut engine, &source, 12)?;
    engine.gossip_finished(&old, true, 12)?;

    for now in [16, 17] {
        let current = candidate(&mut engine, now)?;
        assert_eq!(current.revision(), old.revision() + 1);
        engine.gossip_queued(&current)?;
        engine.gossip_finished(&current, true, now)?;
    }
    assert!(engine.advertisement(30)?.is_none());
    assert!(engine.advertisement(112)?.is_some());
    Ok(())
}

#[test]
fn source_rotation_crosses_bitmap_words_and_never_selects_the_recipient() -> Result<(), Error> {
    let mut engine = Engine::new(
        Limits {
            peers: 131,
            target: 1,
            advertisement_interval: 1,
            repeat_interval: 100,
            ..Limits::default()
        },
        10,
    )?;
    engine.set_local([250; 32], 10);
    for index in 0..131 {
        let source = engine.ensure([index; 32])?;
        if matches!(index, 0 | 63 | 64 | 65 | 129) {
            hello(&mut engine, &source, 10)?;
        }
    }
    let target = engine.connected([64; 32], 10)?;
    for (index, now) in [0, 63, 65, 129].into_iter().zip(10..) {
        let job = candidate(&mut engine, now)?;
        assert_eq!(job.target(), &target);
        assert_eq!(engine.peer(job.source())?, [index; 32]);
        engine.gossip_queued(&job)?;
        engine.gossip_finished(&job, true, now)?;
    }
    assert!(engine.advertisement(14)?.is_none());
    let wrapped = candidate(&mut engine, 110)?;
    assert_eq!(engine.peer(wrapped.source())?, [0; 32]);
    for index in [0, 63, 65] {
        engine.remove_hello([index; 32], 110);
    }
    let earlier_in_same_word = candidate(&mut engine, 110)?;
    assert_eq!(engine.peer(earlier_in_same_word.source())?, [129; 32]);
    Ok(())
}

#[test]
fn only_original_receipts_release_each_source_reference() -> Result<(), Error> {
    let mut engine = Engine::new(
        Limits {
            peers: 4,
            target: 2,
            ..Limits::default()
        },
        10,
    )?;
    engine.set_local([5; 32], 10);
    let replaced = engine.ensure([1; 32])?;
    let source = engine.ensure([2; 32])?;
    hello(&mut engine, &replaced, 10)?;
    hello(&mut engine, &source, 10)?;
    let target = engine.connected([3; 32], 10)?;
    let other_target = engine.connected([4; 32], 10)?;

    let declined = candidate(&mut engine, 10)?;
    assert_eq!(declined.source(), &replaced);
    engine.remove_hello([1; 32], 10);
    let first = candidate(&mut engine, 10)?;
    assert_eq!(first.target(), &target);
    assert_eq!(first.source(), &source);
    engine.gossip_queued(&first)?;
    let second = candidate(&mut engine, 10)?;
    assert_eq!(second.target(), &other_target);
    assert_eq!(second.source(), &source);
    engine.gossip_queued(&second)?;
    assert_eq!(engine.gossip_retired(&declined), Err(Error::Stale));

    engine.remove_hello([2; 32], 10);
    engine.expire(10);
    assert!(engine.find([1; 32]).is_none());
    assert_eq!(engine.find([2; 32]).as_ref(), Some(&source));
    engine.gossip_retired(&first)?;
    assert_eq!(engine.gossip_retired(&first), Err(Error::Stale));
    engine.expire(10);
    assert_eq!(engine.find([2; 32]).as_ref(), Some(&source));
    engine.gossip_finished(&second, false, 10)?;
    engine.expire(10);
    assert!(engine.find([2; 32]).is_none());
    Ok(())
}

#[test]
fn replacing_the_recipient_does_not_inherit_sent_bits() -> Result<(), Error> {
    let mut engine = Engine::new(
        Limits {
            peers: 2,
            target: 1,
            advertisement_interval: 1,
            ..Limits::default()
        },
        10,
    )?;
    engine.set_local([4; 32], 10);
    let source = engine.ensure([1; 32])?;
    hello(&mut engine, &source, 10)?;
    let original = engine.connected([2; 32], 10)?;
    let job = candidate(&mut engine, 10)?;
    engine.gossip_queued(&job)?;
    engine.gossip_finished(&job, true, 10)?;
    assert!(engine.advertisement(11)?.is_none());

    engine.disconnected(&original, 11)?;
    engine.expire(11);
    let replacement = engine.connected([3; 32], 11)?;
    assert_ne!(original, replacement);
    assert_eq!(engine.peer(&original), Err(Error::Stale));
    let fresh = candidate(&mut engine, 11)?;
    assert_eq!(fresh.target(), &replacement);
    assert_eq!(fresh.source(), &source);
    Ok(())
}

#[test]
fn sparse_higher_source_keeps_its_receipt_and_reclaims_retired_mask() -> Result<(), Error> {
    let limits = Limits {
        peers: 1024,
        advertisement_interval: 1,
        ..Limits::default()
    };
    let mut engine = Engine::new(limits, 10)?;
    let target = engine.connected([1; 32], 10)?;
    let mut other = Engine::new(limits, 10)?;
    let foreign = other.connected([1; 32], 10)?;
    assert_eq!(target.value(), foreign.value());
    assert_eq!(engine.disconnected(&foreign, 10), Err(Error::Stale));

    for index in 2..=66 {
        engine.ensure([index; 32])?;
    }
    let high = engine.ensure([67; 32])?;
    hello(&mut engine, &high, 10)?;
    engine.set_local([250; 32], 10);
    engine.expire(10);
    assert_eq!(engine.connections(), 1);
    assert_eq!(engine.suppression_bytes(), 0);
    let original = candidate(&mut engine, 10)?;
    assert_eq!(original.source(), &high);
    assert_eq!(original.target(), &target);
    engine.gossip_queued(&original)?;
    engine.gossip_finished(&original, true, 10)?;
    assert!(engine.advertisement(11)?.is_none());

    engine.disconnected(&target, 11)?;
    engine.disconnected(&target, 11)?;
    assert_eq!(engine.connections(), 0);
    assert!(engine.suppression_bytes() > 0);
    engine.expire(11);
    assert_eq!(engine.suppression_bytes(), 0);

    let replacement = engine.connected([68; 32], 11)?;
    assert_ne!(target, replacement);
    assert_eq!(
        engine.gossip_finished(&original, true, 11),
        Err(Error::Stale)
    );
    let job = candidate(&mut engine, 11)?;
    assert_eq!(job.source(), &high);
    assert_eq!(job.target(), &replacement);
    engine.set_local([68; 32], 11);
    assert_eq!(engine.connections(), 0);
    engine.local_lost(11);
    assert_eq!(engine.connections(), 1);
    engine.connections_lost(11);
    assert_eq!(engine.connections(), 0);
    Ok(())
}
