use super::{Destination, Fault, Instant, Lane, Task, Tasks};
use crate::{
    core::{self, Core, Instance, Limits, Mode, SourceRole, wire},
    server::Delivery,
    test_support::retained_peer,
};
use std::time::Duration;

#[test]
fn deadlines_and_completions_do_not_reorder_connection_queues() -> Result<(), core::Error> {
    let mut instance = Instance::new();
    let mut core = Core::new(
        &mut instance,
        Mode::Service,
        Limits::default(),
        wire::profile::Profile::LITTLE_255,
    )?;
    let room = core.room([7; 64], None)?;
    let mut source = || {
        core.attach_source(
            room,
            SourceRole::Client,
            wire::padding::Decode::Absent,
            None,
        )
    };
    let (a, b) = (source()?, source()?);
    let original = retained_peer(&mut core, room)?;
    let delivery = Delivery::Notification {
        original,
        recent: false,
    };
    let start = Instant::now();
    let due = |delay| start + Duration::from_millis(delay);
    let task = |row, source, sequence, delay| Task {
        sequence,
        delivery,
        destination: Destination::App { row, source },
        queued: false,
        until: due(delay),
    };

    let mut tasks = Tasks::new(4, 2, 0)?;
    assert_eq!(tasks.cells.capacity(), 0);
    assert!(tasks.reserve(4)?);
    let first = tasks.push_reserved(task(0, a, 1, 40))?;
    tasks.push_reserved(task(1, b, 2, 20))?;
    tasks.push_reserved(task(0, a, 3, 30))?;
    let early = tasks.push_reserved(task(0, a, 4, 10))?;
    assert!(!tasks.reserve(1)?);
    tasks.mark_queued(first)?;
    tasks.discard_where(|task| task.sequence == 3);
    assert_eq!(
        tasks
            .lane(Lane::App(0))
            .map(|(_, task)| task.sequence)
            .collect::<Vec<_>>(),
        [1, 4]
    );
    assert_eq!(tasks.deadline(), Some(due(10)));
    assert!(tasks.pop_expired(due(9)).is_none());
    assert_eq!(
        tasks.pop_expired(due(10)).ok_or(Fault::NotFound)?.sequence,
        4
    );

    assert!(tasks.reserve(1)?);
    let replacement = tasks.push_reserved(task(0, a, 5, 15))?;
    assert!(replacement.slot == early.slot);
    assert_eq!(tasks.mark_queued(early), Err(Fault::StaleGeneration));
    tasks.discard(early);
    assert_eq!(tasks.deadline(), Some(due(15)));
    assert_eq!(tasks.lane(Lane::App(1)).count(), 1);
    tasks.discard_lane(Lane::App(1));
    assert_eq!(
        tasks.pop_expired(due(20)).ok_or(Fault::NotFound)?.sequence,
        5
    );
    assert_eq!(tasks.deadline(), Some(due(40)));
    tasks.discard(first);
    assert!(tasks.is_empty());
    assert!(tasks.deadline().is_none());

    assert!(tasks.reserve(1)?);
    tasks.push_reserved(task(0, a, 6, 40))?;
    tasks.clear();
    assert!(tasks.is_empty());
    assert!(tasks.reserve(3)?);
    let first_slot = tasks.push_reserved(task(0, a, 7, 40))?;
    tasks.push_reserved(task(0, a, 8, 40))?;
    tasks.push_reserved(task(1, b, 9, 40))?;
    tasks.discard(first_slot);
    // The first cell still holds the rank entry for sequence 8 while vacant.
    assert!(tasks.reserve(1)?);
    let reused = tasks.push_reserved(task(0, a, 10, 40))?;
    assert!(reused.slot == first_slot.slot);
    for sequence in [8, 9, 10] {
        assert_eq!(
            tasks.pop_expired(due(40)).ok_or(Fault::NotFound)?.sequence,
            sequence
        );
    }
    assert!(tasks.is_empty());
    Ok(())
}
