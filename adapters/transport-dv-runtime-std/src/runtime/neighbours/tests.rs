use super::*;
use crate::runtime::test_queues::TestQueues;

fn check(condition: bool) -> Result<(), Protocol> {
    if condition {
        Ok(())
    } else {
        Err(Protocol::Conflict)
    }
}

#[test]
fn removal_preserves_current_iteration_order_for_route_selection() -> Result<(), Protocol> {
    let instance = Instance::new();
    let mut queues = TestQueues::new()?;
    let mut neighbours = Neighbours::new(&instance, LINEAR_LIMIT + 1)?;
    neighbours.attach(queues.add(5, 1)?, true)?;
    let removed = neighbours.attach(queues.add(2, 2)?, true)?;
    let first = neighbours.attach(queues.add(3, 3)?, true)?;
    let target = first.peer();
    for queue in 4..=u32::try_from(LINEAR_LIMIT).map_err(|_| Protocol::Overflow)? {
        neighbours.attach(queues.add(4, queue)?, true)?;
    }
    let reachability = neighbours.reachability();
    let original = neighbours.revision();
    let backup = neighbours.attach(queues.add(3, 99)?, true)?;
    check(neighbours.first(target) == Some(&first))?;
    check(neighbours.reachability() == reachability && neighbours.revision() != original)?;

    // swap_remove moves the last queue before the previous first choice.
    check(neighbours.detach(&removed)?)?;
    check(neighbours.first(target) == Some(&backup))?;
    check(neighbours.contains(&first) && !neighbours.contains(&removed))?;
    let reachability = neighbours.reachability();
    let before = neighbours.revision();
    check(!neighbours.detach(&backup)?)?;
    check(neighbours.first(target) == Some(&first))?;
    check(neighbours.reachability() == reachability && neighbours.revision() != before)?;

    check(neighbours.detach(&first)?)?;
    check(neighbours.first(target).is_none() && neighbours.reachability() != reachability)
}

#[test]
fn queue_reuse_and_matching_diagnostics_do_not_authorize_old_leases() -> Result<(), Protocol> {
    let instance = Instance::new();
    let foreign = Instance::new();
    let mut queues = TestQueues::new()?;
    let mut other = TestQueues::new()?;
    let direct = queues.add(2, 1)?;
    let other_direct = other.add(2, 1)?;
    check(direct.owner().diagnostic() == other_direct.owner().diagnostic())?;
    check(direct.admission_order() == other_direct.admission_order() && direct != other_direct)?;
    let mut neighbours = Neighbours::new(&instance, LINEAR_LIMIT + 1)?;
    let mut other_neighbours = Neighbours::new(&foreign, 1)?;

    let original = neighbours.attach(direct.clone(), true)?;
    let foreign_lease = other_neighbours.attach(direct.clone(), true)?;
    for queue in 2..=u32::try_from(LINEAR_LIMIT).map_err(|_| Protocol::Overflow)? {
        neighbours.attach(queues.add(2, queue)?, true)?;
    }
    let parallel = neighbours.attach(other_direct, true)?;
    let before = neighbours.revision();
    let reachability = neighbours.reachability();
    check(neighbours.attach(queues.add(3, 1)?, true) == Err(Protocol::Conflict))?;
    check(neighbours.attach(queues.add(2, 100)?, true) == Err(Protocol::Capacity))?;
    check(neighbours.detach(&foreign_lease) == Err(Protocol::Stale))?;
    check(neighbours.revision() == before)?;
    check(!neighbours.detach(&original)?)?;
    queues.remove(&direct)?;
    let new_direct = queues.add(2, 1)?;
    check(direct != new_direct && direct.queue() == new_direct.queue())?;
    let replacement = neighbours.attach(new_direct, true)?;
    check(neighbours.revision() != before && neighbours.reachability() == reachability)?;
    check(neighbours.first(direct.peer()) == Some(&parallel) && neighbours.contains(&replacement))?;
    check(neighbours.detach(&original) == Err(Protocol::Stale))
}
