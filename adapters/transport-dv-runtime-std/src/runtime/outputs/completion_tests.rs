//! Actual output-row ownership handoff, without an Actor source or native IO.
//! Finished/Unsent rows here are metadata fixtures, not crypto/write receipts.
use super::*;
use crate::runtime::test_queues::TestQueues;
use std::rc::Rc;

fn check(value: bool) -> Result<(), Error> {
    if value {
        Ok(())
    } else {
        Err(Protocol::Conflict.into())
    }
}
struct Owner {
    id: u8,
    dropped: Rc<Cell<usize>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.dropped.set(self.dropped.get() + 1);
    }
}
fn token(instance: &Instance) -> Result<Token<'_>, Protocol> {
    Ok(Token {
        domain: instance,
        serial: instance.next()?,
    })
}
fn row<'id>(
    instance: &'id Instance,
    queue: &DirectQueue,
    origin: Option<Owner>,
) -> Result<OutputRow<'id, 'id, 'id, Owner>, Error> {
    let mut bytes = vec![0, 4, 0, 99];
    bytes
        .try_reserve_exact(37)
        .map_err(|_| Protocol::Capacity)?;
    Ok(OutputRow {
        token: token(instance)?,
        neighbour: Neighbour {
            token: token(instance)?,
            direct: queue.clone(),
            reverse: true,
        },
        attribution: if origin.is_some() {
            OutputAttribution::Local {
                origin,
                target: PeerId([4; 32]),
                without_fc: true,
            }
        } else {
            OutputAttribution::Probe
        },
        bounds: Bound {
            until: 123,
            hard: Instant::now()
                .checked_add(std::time::Duration::from_secs(30))
                .ok_or(Protocol::Overflow)?,
        },
        state: OutputState::Finished(WriteOutcome::Unsent),
        bytes: bytes.into(),
        exposed: false,
        queued: false,
    })
}

#[test]
fn refusal_retains_the_same_non_clone_owner_and_all_original_row_facts() -> Result<(), Error> {
    let instance = Instance::new();
    let queue = TestQueues::new()?.add(3, 7)?;
    let dropped = Rc::new(Cell::new(0));
    let other_dropped = Rc::new(Cell::new(0));
    let mut rows = load_rows(
        &instance,
        [
            row(
                &instance,
                &queue,
                Some(Owner {
                    id: 7,
                    dropped: dropped.clone(),
                }),
            )?,
            row(
                &instance,
                &queue,
                Some(Owner {
                    id: 9,
                    dropped: other_dropped.clone(),
                }),
            )?,
        ],
    )?;
    let original = rows[0].token;
    let other = rows[1].token;
    rows[1].state = OutputState::AwaitPhysical;
    rows[1].queued = true;
    rows[1].exposed = true;
    let neighbour = rows[0].neighbour.clone();
    let bounds = rows[0].bounds.budget();
    let bytes = rows[0].bytes.as_ptr();
    let capacity = rows[0].bytes.retained_bytes();
    let seen = Cell::new(0);
    let refused = rows.try_take(original, |origin| {
        seen.set(origin.as_ref().map_or(0, |owner| owner.id));
        Err((Protocol::WouldBlock, origin))
    })?;
    check(matches!(refused, Err(Protocol::WouldBlock)))?;
    check(seen.get() == 7 && dropped.get() == 0 && other_dropped.get() == 0)?;
    check(rows.len() == 2 && rows.position(original)? == 0 && rows.position(other)? == 1)?;
    check(rows[0].origin().is_some_and(|owner| owner.id == 7))?;
    check(
        rows[0].neighbour == neighbour
            && rows[0].bounds.budget().hard == bounds.hard
            && rows[0].bounds.budget().until == bounds.until,
    )?;
    check(
        rows[0].bytes.as_ptr() == bytes
            && rows[0].bytes.retained_bytes() == capacity
            && rows[0].bytes.bytes() == [0, 4, 0, 99],
    )?;
    check(
        matches!(rows[0].state, OutputState::Finished(WriteOutcome::Unsent))
            && !rows[0].queued
            && !rows[0].exposed,
    )?;
    let completed = rows
        .try_take(original, Ok::<_, (Protocol, Option<Owner>)>)?
        .map_err(Error::from)?;
    check(rows.len() == 1 && rows.position(original) == Err(Protocol::Stale))?;
    let moved = rows.position(other)?;
    check(
        rows[moved].progress() == OutputProgress::Retiring
            && rows[moved].queued
            && rows[moved].exposed
            && rows[moved].origin().is_some_and(|owner| owner.id == 9),
    )?;
    check(
        completed.neighbour.as_ref() == Some(&neighbour)
            && completed.outcome == WriteOutcome::Unsent
            && completed.origin.as_ref().is_some_and(|owner| owner.id == 7),
    )?;
    check(dropped.get() == 0 && other_dropped.get() == 0)?;
    drop(completed);
    check(dropped.get() == 1 && other_dropped.get() == 0)?;
    drop(rows);
    check(dropped.get() == 1 && other_dropped.get() == 1)
}

#[test]
fn nonfinished_output_never_calls_the_handoff_or_removes_origin() -> Result<(), Error> {
    let instance = Instance::new();
    let queue = TestQueues::new()?.add(3, 7)?;
    let dropped = Rc::new(Cell::new(0));
    let mut rows = load_rows(
        &instance,
        [row(
            &instance,
            &queue,
            Some(Owner {
                id: 7,
                dropped: dropped.clone(),
            }),
        )?],
    )?;
    let original = rows[0].token;
    let bytes = rows[0].bytes.as_ptr();
    let called = Cell::new(0);
    rows[0].state = OutputState::Ready;
    check(matches!(
        rows.try_take(original, |origin| {
            called.set(called.get() + 1);
            Ok::<_, (Protocol, Option<Owner>)>(origin)
        }),
        Err(Error::Protocol(Protocol::NotReady))
    ))?;
    check(called.get() == 0 && dropped.get() == 0 && rows.len() == 1)?;
    check(
        rows[0].token == original
            && rows[0].bytes.as_ptr() == bytes
            && rows[0].origin().is_some_and(|owner| owner.id == 7),
    )
}

#[test]
fn equal_serial_from_another_domain_cannot_collect_a_finished_output() -> Result<(), Error> {
    let instance = Instance::new();
    let other = Instance::new();
    let queue = TestQueues::new()?.add(3, 7)?;
    let mut rows = load_rows(&instance, [row(&instance, &queue, None)?])?;
    let original = rows[0].token;
    let foreign = other.token()?;
    check(foreign.serial == original.serial)?;
    let called = Cell::new(false);
    check(matches!(
        rows.try_take(foreign, |origin| {
            called.set(true);
            Ok::<_, (Protocol, _)>(origin)
        }),
        Err(Error::Protocol(Protocol::Stale))
    ))?;
    check(!called.get() && rows.position(original)? == 0)
}

#[test]
fn output_without_external_origin_uses_the_same_refusal_then_success_boundary() -> Result<(), Error>
{
    let instance = Instance::new();
    let queue = TestQueues::new()?.add(3, 7)?;
    let mut rows = load_rows(&instance, [row(&instance, &queue, None)?])?;
    let original = rows[0].token;
    let neighbour = rows[0].neighbour.clone();
    check(matches!(
        rows.try_take(original, |origin| { Err((Protocol::WouldBlock, origin)) })?,
        Err(Protocol::WouldBlock)
    ))?;
    check(rows.len() == 1 && rows[0].token == original && rows[0].origin().is_none())?;
    let completed = rows
        .try_take(original, Ok::<_, (Protocol, Option<Owner>)>)?
        .map_err(Error::from)?;
    check(
        rows.is_empty()
            && rows.position(original) == Err(Protocol::Stale)
            && completed.origin.is_none()
            && completed.neighbour.as_ref() == Some(&neighbour)
            && completed.outcome == WriteOutcome::Unsent,
    )
}
