use super::{CallbackWork, Decision, FixedEngine, Instance, OutputPhase, Query, Work, wire};
use gnunet_types::Error;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert exact fixed-lane wire behavior"
)]
fn fixed_lanes_keep_same_dns_id_requests_independent_and_scrub_retired_bytes() -> Result<(), Error>
{
    const WIDTH: usize = 32;
    let mut arena = [0xa5; 2 * WIDTH + 1];
    let domain = Instance::new();
    let query = [0x12, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut answer = [0; WIDTH];
    answer[..query.len()].copy_from_slice(&query);
    answer[2] |= 0x80;
    {
        let mut owner = FixedEngine::<1, 2>::with_storage(&domain, WIDTH, &mut arena)?;
        let source = owner.attach_source()?;
        let client = owner.attach_client()?;
        owner.init(client, wire::PRE_RESOLUTION)?;
        let first = owner.intercept(source, Query::decode(&query)?, 1, 100)?;
        let second = owner.intercept(source, Query::decode(&query)?, 1, 101)?;
        assert_eq!(
            owner.next_work(first)?,
            Work::Client {
                request: first,
                client
            }
        );
        assert_eq!(
            owner.intercept(source, Query::decode(&query)?, 1, 100),
            Err(Error::Capacity)
        );
        let mut callback = [0; WIDTH + 16];
        let (effect, n) = owner.prepare_client(first, client, &mut callback)?;
        let request = wire::Response::decode(&callback[..n])?;
        assert_eq!(request.dns, query);
        owner.queued(effect)?;
        owner.written(effect)?;
        assert_eq!(
            owner.reply(client, request.id, Decision::Answer(&answer))?,
            Some(effect)
        );
        assert_eq!(owner.payload(second)?, query);
        assert_eq!(
            owner.next_work(first)?,
            Work::Source {
                request: first,
                source
            }
        );
        let ready = owner.prepare_source(first)?;
        assert_eq!(ready.dns(), answer);
        let effect = ready.effect();
        owner.queued(effect)?;
        owner.written(effect)?;
        owner.retire(first)?;
        let third = owner.intercept(source, Query::decode(&query)?, 2, 102)?;
        assert_ne!(first, third);
        assert_eq!(owner.payload(first), Err(Error::StaleGeneration));
        assert_eq!(owner.payload_bytes(), 2 * query.len());
    }
    assert!(arena[..2 * WIDTH].iter().all(|&byte| byte == 0));
    assert_eq!(arena[2 * WIDTH], 0xa5);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert indexed callbacks preserve original capabilities through timeout and slot reuse"
)]
fn indexed_callbacks_keep_frozen_membership_and_original_mq_debt() -> Result<(), Error> {
    let mut arena = [0; 4 * 32];
    let domain = Instance::new();
    let mut owner = FixedEngine::<3, 4>::with_storage(&domain, 32, &mut arena)?;
    let source = owner.attach_source()?;
    let older = owner.attach_client()?;
    let newest = owner.attach_client()?;
    owner.init(older, wire::REQUEST_MONITOR)?;
    owner.init(newest, wire::REQUEST_MONITOR)?;
    let bytes = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let query = Query::decode(&bytes)?;
    let first = owner.intercept(source, query, 1, 40)?;
    let second = owner.intercept(source, query, 1, 10)?;

    owner.init(newest, 0)?;
    assert_eq!(owner.ready_client(0), Some(newest));
    assert_eq!(owner.ready_client(newest.slot_index() + 1), Some(newest));
    assert_eq!(owner.next_callback(older)?, None);
    assert_eq!(
        owner.next_callback(newest)?,
        Some(CallbackWork::Send(first))
    );
    let mut frame = [0; 32];
    let (refused, used) = owner.prepare_client(first, newest, &mut frame)?;
    assert_eq!(wire::Response::decode(&frame[..used])?.dns, bytes);
    assert!(owner.pending_client(newest)?);
    assert_eq!(owner.ready_client(0), None);
    assert_eq!(owner.next_callback(newest)?, None);
    owner.reject_prepared(refused)?;
    assert_eq!(owner.queued(refused), Err(Error::StaleGeneration));
    assert_eq!(owner.ready_client(0), Some(newest));
    assert_eq!(
        owner.next_callback(newest)?,
        Some(CallbackWork::Send(second))
    );
    let (effect, used) = owner.prepare_client(second, newest, &mut frame)?;
    let id = wire::Response::decode(&frame[..used])?.id;
    owner.queued(effect)?;
    owner.written(effect)?;
    owner.expire(9);
    assert_eq!(owner.ready_client(0), Some(newest));
    owner.expire(10);
    assert_eq!(owner.next_callback(newest)?, Some(CallbackWork::Close));
    assert_eq!(owner.expired_client(), Some(newest));
    assert_eq!(owner.ready_client(0), None);
    assert_eq!(owner.reply(newest, id, Decision::Forward)?, None);
    assert!(
        owner
            .client_outputs(newest)?
            .eq([(effect, OutputPhase::Written)])
    );
    assert_eq!(owner.retire(second), Err(Error::WouldBlock));
    owner.client_lost(newest)?;
    owner.retire(second)?;

    let replacement = owner.attach_client()?;
    owner.init(replacement, wire::REQUEST_MONITOR | wire::PRE_RESOLUTION)?;
    assert_eq!(owner.next_callback(newest), Err(Error::StaleGeneration));
    assert_eq!(owner.next_callback(replacement)?, None);
    assert_eq!(owner.ready_client(replacement.slot_index()), Some(older));
    assert_eq!(owner.next_callback(older)?, Some(CallbackWork::Send(first)));
    let (effect, used) = owner.prepare_client(first, older, &mut frame)?;
    owner.queued(effect)?;
    owner.written(effect)?;
    assert_eq!(
        owner.reply(
            older,
            wire::Response::decode(&frame[..used])?.id,
            Decision::Forward
        )?,
        Some(effect)
    );
    assert_eq!(owner.next_callback(replacement)?, None);
    assert!(!owner.advance_phases(1)?);
    assert_eq!(owner.ready_client(0), Some(replacement));
    assert_eq!(
        owner.next_callback(replacement)?,
        Some(CallbackWork::Send(first))
    );
    assert!(!owner.pending_client(older)?);
    assert!(owner.client_outputs(replacement)?.next().is_none());
    let reused = owner.intercept(source, query, 11, 70)?;
    assert_ne!(reused, second);
    assert_eq!(reused.slot_index(), second.slot_index());
    assert_eq!(owner.reply(replacement, id, Decision::Forward)?, None);
    owner.expire(40);
    assert_eq!(
        owner.next_callback(replacement)?,
        Some(CallbackWork::Send(reused))
    );
    owner.retire(first)?;
    assert_eq!(owner.deadline(reused)?, 70);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert indexed rounds stop at their original tail across retries"
)]
fn provider_round_visits_only_admissible_work_and_does_not_chase_retries() -> Result<(), Error> {
    let mut arena = [0; 5 * 32];
    let domain = Instance::new();
    let mut owner = FixedEngine::<1, 5>::with_storage(&domain, 32, &mut arena)?;
    let source = owner.attach_source()?;
    let query = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut answer = query;
    answer[2] |= 0x80;
    let query = Query::decode(&query)?;
    let first = owner.intercept(source, query, 1, 10)?;
    let second = owner.intercept(source, query, 1, 20)?;
    for request in [first, second] {
        assert_eq!(owner.next_work(request)?, Work::Resolve(request));
        let job = owner.resolving(request)?;
        owner.resolved(job, &answer)?;
    }
    let query_ready = owner.intercept(source, query, 1, 30)?;
    let dropped = owner.intercept(source, query, 1, 40)?;
    owner.abort(dropped)?;
    assert!(owner.advance_phases(1)?);
    assert!(!owner.advance_phases(2)?);

    let mut cleanup = owner.provider_round(false, false);
    assert_eq!(owner.next_provider_request(&mut cleanup), Some(dropped));
    assert_eq!(owner.next_work(dropped)?, Work::Retire(dropped));
    owner.retire(dropped)?;
    assert_eq!(owner.next_provider_request(&mut cleanup), None);

    let mut replies = owner.provider_round(false, true);
    for request in [first, second] {
        assert_eq!(owner.next_provider_request(&mut replies), Some(request));
        let effect = owner.prepare_source(request)?.effect();
        owner.reject_prepared(effect)?;
        assert_eq!(owner.queued(effect), Err(Error::StaleGeneration));
    }
    assert_eq!(owner.next_provider_request(&mut replies), None);

    let mut queries = owner.provider_round(true, false);
    assert_eq!(owner.next_provider_request(&mut queries), Some(query_ready));
    let query_job = owner.resolving(query_ready)?;
    assert_eq!(owner.next_provider_request(&mut queries), None);
    assert_eq!(owner.next_work(query_ready), Err(Error::WouldBlock));

    let effect = owner.prepare_source(first)?.effect();
    owner.queued(effect)?;
    owner.expire(10);
    let mut cleanup = owner.provider_round(false, false);
    assert_eq!(owner.next_provider_request(&mut cleanup), Some(first));
    assert_eq!(
        owner.next_work(first)?,
        Work::Close(super::Destination::Source(source))
    );
    owner.source_stopped(effect)?;
    owner.retire(first)?;
    owner.expire(30);
    assert_eq!(owner.next_work(query_ready)?, Work::Cancel(query_job));
    Ok(())
}
