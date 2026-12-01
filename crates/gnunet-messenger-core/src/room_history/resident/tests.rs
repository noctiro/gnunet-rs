#![expect(
    clippy::panic_in_result_fn,
    reason = "The fallible history fixture asserts slot and byte accounting invariants"
)]

use super::*;
use crate::{Brand, Instance, MessagePhase, model::node, wire::envelope::Kind};

#[test]
fn decryption_survives_growth_and_clears_work_before_slot_reuse() -> Result<(), Error> {
    let mut instance = Instance::new();
    let brand = Brand::new(&mut instance);
    let width = u64::BITS as u8;
    let mut history = RoomHistory::owned(usize::from(width) + 1, Mode::Client)?;
    let mut private = node(brand, 1, 0, 1, 1, 1)?;
    private.kind = Kind::PRIVATE;
    private.phase = MessagePhase::AwaitingEpoch;
    let early = history.insert_idle(private)?;
    history.refresh_decryption(early)?;
    assert!(history.take_decryption()? == Some(early));
    for hash in 2..=width {
        history.insert_idle(node(brand, hash, 0, 1, 1, u64::from(hash))?)?;
    }

    let mut secret = node(brand, width + 1, 0, 1, 1, u64::from(width) + 1)?;
    secret.kind = Kind::SECRET;
    secret.phase = MessagePhase::AwaitingEpoch;
    let before = history.bytes()?;
    let budget = history.minimum_extra_bytes()?;
    assert!(matches!(
        history.prepare_admission(&secret.hash, budget - 1),
        Err(Error::Protocol(Fault::Capacity))
    ));
    assert_eq!(history.bytes()?, before);
    assert!(!history.has_ready_decryption());
    let late = history
        .prepare_admission(&secret.hash, budget)?
        .insert_idle(secret);
    assert_eq!(history.bytes()? - before, budget);
    history.refresh_decryption(late)?;
    history.decryption().ok_or(Fault::Conflict)?.wake_private();
    assert!(history.take_decryption()? == Some(late));
    assert!(history.take_decryption()? == Some(early));

    history.wake_epoch_decryption(&[0; 64]);
    assert!(history.has_ready_decryption());
    history.remove(late)?;
    let reused = history.insert_idle(node(brand, width + 2, 0, 1, 1, u64::from(width) + 2)?)?;
    assert_eq!(reused.index, late.index);
    assert_ne!(reused.generation, late.generation);
    history.wake_epoch_decryption(&[0; 64]);
    assert!(history.take_decryption()?.is_none());
    Ok(())
}

#[test]
fn replacing_and_reclaiming_a_parked_generation_updates_its_dependencies() -> Result<(), Error> {
    let mut instance = Instance::new();
    let brand = Brand::new(&mut instance);
    let mut history = RoomHistory::owned(1, Mode::Service)?;
    let mut waiting = node(brand, 3, 1, 1, 1, 1)?;
    waiting.phase = MessagePhase::AwaitingParents;
    let at = history.insert_idle(waiting)?;
    history.refresh_waiting(at)?;
    assert!(!history.has_ready());

    drop(history.prepare_replacement(at)?);
    history.wake_dependants(&[1; 64])?;
    assert!(history.dequeue()? == Some(at));
    history.refresh_waiting(at)?;

    let mut replacement = node(brand, 3, 0, 1, 1, 1)?;
    replacement.parents[1] = [2; 64];
    replacement.phase = MessagePhase::AwaitingParents;
    history.prepare_replacement(at)?.insert(replacement);
    assert!(history.dequeue()? == Some(at));
    history.refresh_waiting(at)?;
    history.wake_dependants(&[1; 64])?;
    assert!(!history.has_ready());
    history.wake_dependants(&[2; 64])?;
    assert!(history.dequeue()? == Some(at));
    history.refresh_waiting(at)?;

    history.remove(at)?;
    let reused = history.insert_idle(node(brand, 4, 2, 1, 1, 2)?)?;
    assert_eq!(at.index, reused.index);
    assert_ne!(at.generation, reused.generation);
    history.wake_dependants(&[2; 64])?;
    assert!(!history.has_ready());
    Ok(())
}

#[test]
fn deletion_order_and_deadline_survive_replacement_but_not_slot_reuse() -> Result<(), Error> {
    let mut instance = Instance::new();
    let brand = Brand::new(&mut instance);
    let mut history = RoomHistory::owned(2, Mode::Service)?;
    let first = history.insert_idle(node(brand, 1, 0, 1, 1, 1)?)?;
    history.schedule_deletion(first, 30, [8; 64])?;
    let second = history.insert_idle(node(brand, 2, 0, 1, 1, 2)?)?;
    history.schedule_deletion(second, 20, [9; 64])?;
    history.schedule_deletion(second, 50, [10; 64])?;
    assert_eq!(history.deletion_deadline(), Some(20));
    assert!(history.due_deletion(19)?.is_none());
    assert!(history.due_deletion(20)? == Some(second));
    assert!(history.due_deletion(30)? == Some(first));
    history
        .prepare_replacement(first)?
        .insert(node(brand, 1, 0, 1, 1, 1)?);
    assert!(history.due_deletion(30)? == Some(first));
    history.remove(second)?;
    assert_eq!(history.deletion_deadline(), Some(30));
    let reused = history.insert_idle(node(brand, 3, 0, 1, 1, 3)?)?;
    assert_ne!(reused.generation, second.generation);
    history.remove(first)?;
    assert_eq!(history.deletion_deadline(), None);
    assert!(history.due_deletion(50)?.is_none());
    Ok(())
}
