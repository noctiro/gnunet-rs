//! Scheduling and physical settlement over the production output table.
use super::*;
use crate::runtime::test_queues::TestQueues;

fn check(value: bool) -> Result<(), Protocol> {
    if value {
        Ok(())
    } else {
        Err(Protocol::Conflict)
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
    attribution: OutputAttribution<'id, ()>,
) -> Result<OutputRow<'id, 'id, 'id, ()>, Protocol> {
    // Only the production scheduling policy is exercised here. These empty
    // metadata rows claim no crypto, native admission or physical outcome.
    Ok(OutputRow {
        token: token(instance)?,
        neighbour: Neighbour {
            token: token(instance)?,
            direct: queue.clone(),
            reverse: true,
        },
        attribution,
        bounds: Bound {
            until: 100,
            hard: Instant::now()
                .checked_add(std::time::Duration::from_secs(30))
                .ok_or(Protocol::Overflow)?,
        },
        state: OutputState::Ready,
        bytes: FrameBuffer::default(),
        exposed: false,
        queued: false,
    })
}
fn local(target: PeerId, without_fc: bool) -> OutputAttribution<'static, ()> {
    OutputAttribution::Local {
        origin: None,
        target,
        without_fc,
    }
}

fn allowed<J>(outputs: &Outputs<'_, '_, '_, J>, token: Token<'_>) -> bool {
    outputs.admissible().any(|current| current == token)
}

#[test]
fn local_target_order_survives_swap_remove_partial_and_retirement() -> Result<(), Error> {
    let domain = Instance::new();
    let queue = TestQueues::new()?.add(2, 1)?;
    let target = PeerId([3; 32]);
    let mut rows = load_rows(
        &domain,
        [
            row(&domain, &queue, OutputAttribution::Probe)?,
            row(&domain, &queue, local(target, false))?,
            row(&domain, &queue, OutputAttribution::Probe)?,
            row(&domain, &queue, local(PeerId([4; 32]), false))?,
            row(&domain, &queue, local(target, false))?,
        ],
    )?;
    let completed = rows[0].token;
    let first = rows[1].token;
    let control = rows[2].token;
    let other = rows[3].token;
    let second = rows[4].token;
    rows.finish(0, WriteOutcome::Written);
    check(allowed(&rows, first) && !allowed(&rows, second))?;
    let _retired = rows.try_take(completed, Ok::<_, (Protocol, _)>)??;
    check(rows.position(second)? < rows.position(first)?)?;
    check(allowed(&rows, first) && !allowed(&rows, second))?;

    // Queueing and a partial write do not settle the predecessor. Its own
    // native continuation remains permissible, while new staging does not.
    let i = rows.position(first)?;
    rows[i].state = OutputState::Staged;
    rows[i].queued = true;
    rows[i].exposed = true;
    check(!rows.has_predecessor(&rows[i]))?;
    check(!allowed(&rows, first) && !allowed(&rows, second))?;
    rows[i].state = OutputState::AwaitPhysical;
    check(!allowed(&rows, second))?;
    check(allowed(&rows, control) && allowed(&rows, other))?;

    // A terminal failure releases order without needing metadata removal;
    // this is a policy fixture, not a report of an executed native write.
    rows.finish(i, WriteOutcome::Lost(Some(true)));
    check(allowed(&rows, second))?;
    let _retired = rows.try_take(first, Ok::<_, (Protocol, _)>)??;
    check(allowed(&rows, second))?;
    Ok(())
}

#[test]
fn control_and_forwarded_outputs_do_not_join_a_local_target_chain() -> Result<(), Protocol> {
    let domain = Instance::new();
    let queue = TestQueues::new()?.add(2, 1)?;
    let target = PeerId([3; 32]);
    let mut rows = load_rows(
        &domain,
        [
            row(&domain, &queue, local(target, false))?,
            row(
                &domain,
                &queue,
                OutputAttribution::Forwarded {
                    parent: token(&domain)?,
                    without_fc: false,
                },
            )?,
            row(&domain, &queue, local(target, true))?,
            row(&domain, &queue, local(target, false))?,
        ],
    )?;
    let forwarded = rows[1].token;
    let control = rows[2].token;
    let second = rows[3].token;
    check(allowed(&rows, forwarded) && allowed(&rows, control))?;
    check(!allowed(&rows, second))?;
    rows.finish(0, WriteOutcome::Unsent);
    check(allowed(&rows, second))?;
    // Both bypass rows remain unsettled; neither can hold local data back.
    check(rows[1].state.outcome().is_none() && rows[2].state.outcome().is_none())?;
    check(allowed(&rows, forwarded) && allowed(&rows, control))
}

#[test]
fn output_selection_prefers_retirement_and_rotates_past_a_blocked_target() -> Result<(), Error> {
    let domain = Instance::new();
    let queue = TestQueues::new()?.add(2, 1)?;
    let target = PeerId([3; 32]);
    let mut rows = load_rows(
        &domain,
        [
            row(&domain, &queue, local(target, false))?,
            row(&domain, &queue, local(target, false))?,
            row(&domain, &queue, local(PeerId([4; 32]), false))?,
            row(&domain, &queue, OutputAttribution::Probe)?,
        ],
    )?;
    rows[0].state = OutputState::Staged;
    rows[0].queued = true;
    rows.finish(3, WriteOutcome::Unsent);
    let first = rows[0].token;
    let second = rows[1].token;
    let other = rows[2].token;
    let completed = rows[3].token;
    let mut cursor = 1;
    check(rows.next(&mut cursor) == Some((completed, OutputProgress::Finished)))?;
    let _retired = rows.try_take(completed, Ok::<_, (Protocol, _)>)??;
    check(rows.next(&mut cursor) == Some((other, OutputProgress::Ready)))?;
    rows[0].state = OutputState::AwaitPhysical;
    check(rows.next(&mut cursor) == Some((first, OutputProgress::Retiring)))?;
    rows.finish(0, WriteOutcome::Lost(None));
    let _retired = rows.try_take(first, Ok::<_, (Protocol, _)>)??;
    check(rows.next(&mut cursor) == Some((second, OutputProgress::Ready)))?;
    check(rows.next(&mut cursor) == Some((other, OutputProgress::Ready)))?;
    Ok(())
}
