//! Local typed staging and claim-order boundaries. These tests construct no
//! cryptographic grant, native write completion or remote acknowledgement.
use super::*;

fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Conflict) }
}
fn admit(engine: &mut Engine, id: &VirtualId) -> Result<VirtualAttempt, Error> {
    engine.dv_try_virtual(id, |claim, _| Ok(claim))?
}
fn fixture() -> Result<(Engine, Source, ClientId, PathId), Error> {
    let local = PeerId([1; 32]);
    let mut engine = Engine::new(local, Limits::default())?;
    let origin = engine.accept()?;
    let source = engine.dv_attach_source(local)?;
    let path = engine.dv_install_path(
        &source,
        PeerId([2; 32]),
        test_box_mtu(1024)?,
        Duration(1_000),
        Times::shared_coordinate(0),
    )?;
    Ok((engine, source, origin, path))
}
fn stage(
    engine: &mut Engine,
    path: &PathId,
    origin: Option<ClientId>,
    control: bool,
    expires: u64,
) -> Result<VirtualId, Error> {
    let job = engine.job_serial.checked_add(1).ok_or(Error::Overflow)?;
    let prepared = engine.prepare_virtual(
        VirtualPlan {
            path: path.clone(),
            job,
            origin,
            mid: job.to_be_bytes(),
            remote: None,
            expires,
            control,
        },
        engine.limits.messages,
    )?;
    let body = FrameBuffer::from(message(64, 4)?);
    engine.buffered_other = engine
        .buffered_other
        .checked_add(body.retained_bytes())
        .ok_or(Error::Overflow)?;
    engine.job_serial = job;
    let key = engine.dv_bridge.commit_virtual(prepared, body);
    Ok(engine.virtual_id(key))
}

#[test]
fn reusing_a_completed_slot_keeps_stream_order_and_rejects_its_old_claim() -> Result<(), Error> {
    let (mut engine, _, origin, path) = fixture()?;
    let completed = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let first = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let later = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let refused = engine
        .dv_try_virtual(&completed, |claim, _| Err::<(), _>(claim))?
        .err()
        .ok_or(Error::Conflict)?;
    let completed_claim = admit(&mut engine, &completed)?;
    engine
        .dv_finish_virtual(completed_claim)
        .map_err(|refused| refused.reason)?;
    let reused = stage(&mut engine, &path, Some(origin), false, 100)?;
    check(
        completed.key.slot == reused.key.slot
            && engine.dv_virtual_canceled(&completed)
            && !engine.dv_virtual_canceled(&reused)
            && matches!(admit(&mut engine, &completed), Err(Error::Stale))
            && matches!(engine.dv_discard_unadmitted(&completed), Err(Error::Stale)),
    )?;
    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == first),
    )?;
    check(matches!(admit(&mut engine, &later), Err(Error::NotReady)))?;
    let first_claim = admit(&mut engine, &first)?;
    // Admission of the first packet is enough. Its retained local outcome or
    // remote reliability debt must not hold the next original packet forever.
    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == later),
    )?;
    let later_claim = admit(&mut engine, &later)?;
    let reused_claim = admit(&mut engine, &reused)?;
    check(
        engine
            .dv_finish_virtual(refused)
            .is_err_and(|r| r.reason == Error::Stale),
    )?;
    engine
        .dv_finish_virtual(reused_claim)
        .map_err(|r| r.reason)?;
    engine
        .dv_finish_virtual(later_claim)
        .map_err(|r| r.reason)?;
    engine
        .dv_finish_virtual(first_claim)
        .map_err(|refused| refused.reason)?;
    Ok(())
}

#[test]
fn detaching_then_refusing_releases_the_slot_and_unblocks_the_stream() -> Result<(), Error> {
    let (mut engine, source, origin, path) = fixture()?;
    let first = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let next = stage(&mut engine, &path, Some(origin), false, 100)?;
    let result = engine.dv_try_virtual(&first, |_, mut frame| {
        let loan = frame.take_buffer_with_prefix(0, 4).ok_or(Error::NotFound)?;
        check(loan.len() == 4)?;
        Err::<(), Error>(Error::WouldBlock)
    });
    check(
        result == Err(Error::Conflict)
            && engine.buffered_bytes() == 4
            && engine.dv_source_debts(&source) == 1
            && engine.dv_virtual_canceled(&first)
            && engine
                .dv_virtual_packet()
                .is_some_and(|packet| packet.id() == next),
    )?;
    let claim = admit(&mut engine, &next)?;
    engine.dv_finish_virtual(claim).map_err(|r| r.reason)
}

#[test]
fn claims_preserve_one_stream_without_blocking_controls_other_peers_or_origins() -> Result<(), Error>
{
    let (mut engine, source, origin, path) = fixture()?;
    let peer = PeerId([2; 32]);
    let other_origin = engine.accept()?;
    let other_peer = PeerId([3; 32]);
    let other_path = engine.dv_install_path(
        &source,
        other_peer,
        test_box_mtu(1024)?,
        Duration(1_000),
        Times::shared_coordinate(0),
    )?;
    let first = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let later = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let independent = stage(&mut engine, &path, Some(other_origin.clone()), false, 100)?;
    let elsewhere = stage(&mut engine, &other_path, Some(origin), false, 100)?;
    let control = stage(&mut engine, &path, None, true, 100)?;

    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == control && packet.without_fc),
    )?;
    let deadline = engine
        .dv_virtual_packet_where(|packet| packet.id() == first)
        .ok_or(Error::NotFound)?
        .until;
    let refused = engine
        .dv_try_virtual(&first, |claim, _| Err::<(), _>(claim))?
        .err()
        .ok_or(Error::Conflict)?;
    check(matches!(admit(&mut engine, &later), Err(Error::NotReady)))?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.id() == later)
            .is_none(),
    )?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.origin == Some(&other_origin))
            .is_some_and(|packet| packet.id() == independent),
    )?;
    check(
        engine
            .dv_virtual_packet_where(|packet| packet.target != peer)
            .is_some_and(|packet| packet.id() == elsewhere),
    )?;
    // The other target sorts before the independent submitter in the stream
    // index, but its packet arrived later. A refused head cannot reorder them.
    check(
        engine
            .dv_virtual_packet_where(|packet| !packet.without_fc && packet.id() != first)
            .is_some_and(|packet| packet.id() == independent),
    )?;
    let _independent_claim = admit(&mut engine, &independent)?;
    let _elsewhere_claim = admit(&mut engine, &elsewhere)?;
    let _control_claim = admit(&mut engine, &control)?;

    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == first && packet.until == deadline),
    )?;
    let first_claim = admit(&mut engine, &first)?;
    check(
        engine
            .dv_finish_virtual(refused)
            .is_err_and(|error| error.reason == Error::Stale),
    )?;
    check(admit(&mut engine, &later).is_ok())?;
    engine.dv_finish_virtual(first_claim).map_err(|r| r.reason)
}

#[test]
fn expired_or_retired_rows_cannot_hold_or_reopen_a_stream() -> Result<(), Error> {
    let (mut engine, source, origin, path) = fixture()?;
    let expired = stage(&mut engine, &path, Some(origin.clone()), false, 5)?;
    let head = stage(&mut engine, &path, Some(origin.clone()), false, 100)?;
    let middle = stage(&mut engine, &path, Some(origin.clone()), false, 5)?;
    let live = stage(&mut engine, &path, Some(origin), false, 100)?;
    engine.time_at(Times::shared_coordinate(10))?;
    check(matches!(admit(&mut engine, &expired), Err(Error::NotReady)))?;
    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == head),
    )?;
    check(matches!(admit(&mut engine, &live), Err(Error::NotReady)))?;
    engine.dv_discard_unadmitted(&middle)?;
    check(matches!(admit(&mut engine, &live), Err(Error::NotReady)))?;
    let claim = admit(&mut engine, &head)?;
    check(
        engine
            .dv_virtual_packet()
            .is_some_and(|packet| packet.id() == live),
    )?;
    engine.dv_withdraw_path(&path)?;
    check(engine.dv_virtual_packet().is_none())?;
    check(matches!(admit(&mut engine, &live), Err(Error::NotReady)))?;
    engine.dv_begin_retire_source(&source)?;
    check(engine.dv_virtual_packet().is_none())?;
    check(matches!(admit(&mut engine, &live), Err(Error::Stale)))?;
    engine.dv_finish_virtual(claim).map_err(|r| r.reason)?;

    let (mut foreign, _, _, _) = fixture()?;
    check(matches!(admit(&mut foreign, &live), Err(Error::Stale)))
}

#[test]
fn replaced_head_does_not_hide_a_current_frame_or_reorder_other_streams() -> Result<(), Error> {
    let (mut engine, source, origin, previous_path) = fixture()?;
    let peer = PeerId([2; 32]);
    let canceled = stage(
        &mut engine,
        &previous_path,
        Some(origin.clone()),
        false,
        100,
    )?;
    let other_peer = PeerId([3; 32]);
    let install = |engine: &mut Engine, target| {
        engine.dv_install_path(
            &source,
            target,
            test_box_mtu(1024)?,
            Duration(1_000),
            Times::shared_coordinate(0),
        )
    };
    let other_path = install(&mut engine, other_peer)?;
    let older = stage(&mut engine, &other_path, Some(origin.clone()), false, 100)?;
    let current_path = install(&mut engine, peer)?;
    let current = stage(&mut engine, &current_path, Some(origin), false, 100)?;

    check(matches!(
        admit(&mut engine, &canceled),
        Err(Error::NotReady)
    ))?;
    check(engine.dv_virtual_packet().is_some_and(|p| p.id() == older))?;
    check(
        engine
            .dv_virtual_packet_where(|p| p.target == peer)
            .is_some_and(|p| p.id() == current),
    )?;
    let claim = admit(&mut engine, &current)?;
    engine.dv_discard_unadmitted(&canceled)?;
    engine.dv_finish_virtual(claim).map_err(|r| r.reason)?;
    check(engine.dv_virtual_packet().is_some_and(|p| p.id() == older))
}
