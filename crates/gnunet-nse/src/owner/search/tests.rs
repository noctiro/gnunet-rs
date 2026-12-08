use crate::owner::*;

fn work_service(instance: &mut Instance) -> Result<Service<'_, 0, 0>, Error> {
    Service::new(
        instance,
        Config {
            work_bits: WorkBits::new(0)?,
            ..Config::default()
        },
    )
}

fn start_search<'i>(
    service: &mut Service<'i, 0, 0>,
    key: [u8; 32],
    counter: u64,
) -> Result<WorkRequest<'i>, Error> {
    let barrier = service.begin_identity_change()?;
    service.finish_identity_change_durable(
        &barrier,
        key,
        ProofRecovery::Checkpoint(counter),
        1,
        &mut [],
    )?;
    service.work_request().ok_or(Error::NotReady)
}

#[test]
fn cancelled_work_leaves_the_original_request_ready_to_retry() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut service = work_service(&mut instance)?;
    let request = start_search(&mut service, [1; 32], 7)?;
    let cancelled = service
        .prepare_work(&request, 1)?
        .evaluate(&mut [], || Err(Error::Cancelled));
    assert!(matches!(cancelled, Err(Error::Cancelled)));
    assert_eq!(service.work_request(), Some(request));
    assert_eq!(service.local_proof(), None);
    assert!(service.next_durable_persist()?.is_none());

    let completed = service
        .prepare_work(&request, 1)?
        .evaluate(&mut [], || Ok(()))?;
    let proof = 7_u64.to_be_bytes();
    assert_eq!(
        service.complete_work(&request, completed, 1)?,
        WorkProgress::Found(proof)
    );
    assert_eq!(
        service.pending_proof_update(),
        Some(ProofUpdate::Candidate(proof))
    );
    Ok(())
}

#[test]
fn retired_work_cannot_update_the_replacement_identity() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut service = work_service(&mut instance)?;
    let original = start_search(&mut service, [1; 32], 7)?;
    let batch = service.prepare_work(&original, 1)?;
    let completed = service
        .prepare_work(&original, 1)?
        .evaluate(&mut [], || Ok(()))?;
    let replacement = start_search(&mut service, [1; 32], 13)?;

    assert_eq!(
        service.complete_work(&original, completed, 1),
        Err(Error::Stale)
    );
    let completed = batch.evaluate(&mut [], || Ok(()))?;
    assert_eq!(
        service.complete_work(&replacement, completed, 1),
        Err(Error::Stale)
    );
    assert_eq!(service.work_request(), Some(replacement));
    assert_eq!(service.local_proof(), None);
    assert!(service.next_durable_persist()?.is_none());

    let completed = service
        .prepare_work(&replacement, 1)?
        .evaluate(&mut [], || Ok(()))?;
    let proof = 13_u64.to_be_bytes();
    assert_eq!(
        service.complete_work(&replacement, completed, 1)?,
        WorkProgress::Found(proof)
    );
    let pending = service.next_durable_persist()?.ok_or(Error::NotReady)?;
    assert_eq!(pending.update(), ProofUpdate::Candidate(proof));
    service.durable_persisted(&pending, Ok(()))?;
    assert_eq!(service.local_proof(), Some(proof));
    Ok(())
}

#[test]
fn matching_computation_cannot_authorize_a_foreign_request() -> Result<(), Error> {
    let mut first = Instance::new();
    let mut second = Instance::new();
    let mut source = work_service(&mut first)?;
    let mut destination = work_service(&mut second)?;
    let foreign = start_search(&mut source, [1; 32], 7)?;
    let active = start_search(&mut destination, [1; 32], 7)?;

    let compute = || {
        source
            .prepare_work(&foreign, 1)?
            .evaluate(&mut [], || Ok(()))
    };
    assert_eq!(
        destination.complete_work(&foreign, compute()?, 1),
        Err(Error::Stale)
    );
    assert_eq!(destination.work_request(), Some(active));
    assert_eq!(
        destination.complete_work(&active, compute()?, 1)?,
        WorkProgress::Found(7_u64.to_be_bytes())
    );
    Ok(())
}

#[test]
fn work_delay_starts_at_batch_completion() -> Result<(), Error> {
    let started_at = 100;
    let completed_at = 300;
    let config = Config {
        work_bits: WorkBits::new(511)?,
        work_delay_micros: 50,
        ..Config::default()
    };
    let mut instance = Instance::new();
    let mut service = Service::<0, 0>::new(&mut instance, config)?;
    let mut scratch = std::vec![ProofBlock::new(); crypto::PROOF_MEMORY_BLOCKS];
    let barrier = service.begin_identity_change()?;
    service.finish_identity_change(
        &barrier,
        [3; 32],
        (u64::MAX - 1).to_be_bytes(),
        started_at,
        &mut scratch,
    )?;
    let first = service.work_alarm.ok_or(Error::NotReady)?;
    assert_eq!(
        service.alarm_fired(&first, started_at)?,
        AlarmProgress::Work
    );
    let request = service.work_request().ok_or(Error::NotReady)?;
    let completed = service
        .prepare_work(&request, 1)?
        .evaluate(&mut scratch, || Ok(()))?;
    assert_eq!(
        service.complete_work(&request, completed, completed_at)?,
        WorkProgress::More
    );

    let next = service.work_alarm.ok_or(Error::NotReady)?;
    let due = completed_at + config.work_delay_micros;
    assert_eq!(next.deadline(), due);
    assert_eq!(service.alarm_fired(&next, due - 1)?, AlarmProgress::Early);
    assert!(service.work_request().is_none());
    assert_eq!(service.alarm_fired(&next, due)?, AlarmProgress::Work);
    assert_eq!(
        service.work_request().ok_or(Error::NotReady)?.counter,
        u64::MAX
    );
    Ok(())
}
