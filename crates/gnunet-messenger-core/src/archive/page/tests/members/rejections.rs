//! Signed rejection proofs remain graph facts and never become replayable bodies.

use super::*;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert the rejection, replay and deletion behavior across a selected root"
)]
fn rejected_original_releases_its_slot_and_keeps_authenticated_ancestry() -> Result<(), Error> {
    const MAXIMUM: usize = 8192;
    let limits = Limits {
        messages_per_room: 3,
        ..Limits::default()
    };
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer(PEER)?;
    let room = core.room(ROOM, None)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    let mut seed = Zeroizing::new([56; 36]);
    seed[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::from_serialized(&seed[..])?;
    let public = key.public_key()?;
    let sender = [17; 32];
    core.bind_service_client(source, public, sender)?;
    let sign = |previous: &Hash, body: Body<'_>, at| signed(&key, &sender, previous, body, at);
    let address = (room, source);
    let zero = [0; 64];
    let join = sign(
        &zero,
        Body::Join {
            epoch: &zero,
            public_key: wire::PublicKey::new(&public)?,
            hpke_key: HpkePublicKey::new(&[0; 36])?,
        },
        1,
    )?;
    let epoch = submit(&mut core, address, &join, 1)?;
    let invalid = sign(
        &epoch,
        Body::Deletion {
            hash: &epoch,
            delay: RelativeTime::from_micros(u64::MAX),
        },
        2,
    )?;
    let rejected = submit(&mut core, address, &invalid, 2)?;
    assert_eq!(
        core.message(room, &rejected)?.phase(),
        MessagePhase::Rejected
    );
    let text = sign(
        &rejected,
        Body::Text {
            text: Text::new(b"valid child of a rejected original")?,
        },
        3,
    )?;
    let child = submit(&mut core, address, &text, 3)?;
    assert!(core.message(room, &child)?.history_complete());
    assert_eq!(core.working_messages(room)?, 3);

    let hashes = [rejected];
    let plan = core.begin_graph_detachment(room, &hashes)?;
    let mut page_bytes = [0; 2048];
    let mut working_bytes = [0; MAXIMUM];
    let mut cells = [const { ArchiveOriginalCell::EMPTY }; 2];
    let mut originals = ArchiveOriginals::new(&mut cells);
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let prepared = plan.prepare_page_into(ID, &mut page_bytes, no_cold)?;
    let working = plan.prepare_checkpoint_into(&mut working_bytes, &mut originals, no_cold)?;
    plan.settle(&originals)?;
    assert_eq!(core.working_messages(room)?, 2);

    let native = NativePage(prepared.expose());
    let mut cells = [ArchiveHistoryCell::EMPTY];
    let page = CommittedGraphPage::open(&native, ID, limits, &mut cells)?;
    let proof = page.entry(0)?;
    assert_eq!(proof.phase(), MessagePhase::Rejected);
    assert!(proof.original().is_none());
    assert_eq!(
        page.record(0)?.frame.map(|(_, bytes)| bytes),
        Some(invalid.expose())
    );

    let mut next = Instance::new();
    let mut working = Working(working.expose());
    let generation = ArchiveRead::generation(&working);
    let (recovered, mut index) =
        Core::stage_archive_recovery(&mut next, &mut working, limits, PROFILE, MAXIMUM)?
            .index_pages(generation, NAMESPACE)?
            .add_page(&native, ID)?
            .accept()?;
    let view = index.room_history(&ROOM).ok_or(Fault::NotFound)?;
    assert!(view.detached_original_location(&rejected).is_none());

    let mut restored = recovered.into_parts().0;
    restored.configure_local_peer(PEER)?;
    let restored_room = restored.retained_rooms().next().ok_or(Fault::NotFound)?;
    let remote = restored.attach_source(
        restored_room,
        SourceRole::Peer([19; 32]),
        padding::Decode::Absent,
        None,
    )?;
    let mut bad = Zeroizing::new([0; 1024]);
    let bad = &mut bad[..invalid.expose().len()];
    bad.copy_from_slice(invalid.expose());
    bad[wire::envelope::SIGNATURE_LEN - 1] ^= 1;
    assert!(
        restored
            .receive_borrowed_with_history(remote, metadata(epoch), LAYOUT, bad, view)
            .is_err()
    );
    assert_eq!(
        restored.receive_borrowed_with_history(
            remote,
            metadata(epoch),
            LAYOUT,
            invalid.expose(),
            view
        )?,
        rejected,
    );
    assert_eq!(restored.working_messages(restored_room)?, 2);
    assert!(!restored.has_work(restored_room)?);

    // Use the original live member's permission to schedule and erase the proof.
    let delete = sign(
        &child,
        Body::Deletion {
            hash: &rejected,
            delay: RelativeTime::from_micros(10),
        },
        4,
    )?;
    let deletion =
        core.receive_borrowed_with_history(source, metadata(epoch), LAYOUT, delete.expose(), view)?;
    let mut edit = None;
    core.advance_with_detached_deletion(room, 4, view, &mut edit)?;
    assert_eq!(
        core.message(room, &deletion)?.phase(),
        MessagePhase::Applied
    );
    let edit = edit.ok_or(Fault::NotReady)?;
    assert!(!edit.erases_original());
    let revision = generation.checked_add(1).ok_or(Fault::Overflow)?;
    let identity = GraphPageIdentity::new(NAMESPACE, ROOM, revision, ID.ordinal());
    let mut scheduled = [0; 2048];
    let scheduled = edit.prepare_into(&page, identity, &mut scheduled)?;
    assert!(matches!(
        index.stage_page(&scheduled, identity, Some(&page), limits, 0),
        Err(Error::Protocol(Fault::Capacity))
    ));
    index.stage_page(&scheduled, identity, Some(&page), limits, MAXIMUM)?;
    let mut other = GraphIndex::empty(NAMESPACE, generation, Some(PEER));
    assert_eq!(
        other.settle_page(identity, Some(PEER)),
        Err(Fault::StaleGeneration.into())
    );
    assert_eq!(
        index.carry_forward(revision, Some(PEER)),
        Err(Fault::Conflict.into())
    );
    assert!(index.next_deletion().is_none());
    index.discard_staged_page();
    assert_eq!(
        index.settle_page(identity, Some(PEER)),
        Err(Fault::StaleGeneration.into())
    );
    index.stage_page(&scheduled, identity, Some(&page), limits, MAXIMUM)?;
    let wrong_page = GraphPageIdentity::new(NAMESPACE, ROOM, revision, ID.ordinal() ^ 1);
    assert_eq!(
        index.settle_page(wrong_page, Some(PEER)),
        Err(Fault::StaleGeneration.into())
    );
    index.settle_page(identity, Some(PEER))?;
    assert!(index.expire_deletion(13)?.is_none());
    let edit = index.expire_deletion(14)?.ok_or(Fault::NotReady)?;
    assert!(edit.erases_original());

    let mut cells = [ArchiveHistoryCell::EMPTY];
    let selected = NativePage(scheduled.expose());
    let selected = CommittedGraphPage::open(&selected, identity, limits, &mut cells)?;
    let revision = revision.checked_add(1).ok_or(Fault::Overflow)?;
    let identity = GraphPageIdentity::new(NAMESPACE, ROOM, revision, ID.ordinal());
    let mut erased = [0; 2048];
    let erased = edit.prepare_into(&selected, identity, &mut erased)?;
    index.stage_page(&erased, identity, Some(&selected), limits, MAXIMUM)?;
    index.settle_page(identity, Some(PEER))?;
    assert!(index.next_deletion().is_none());

    let mut cells = [ArchiveHistoryCell::EMPTY];
    let erased = NativePage(erased.expose());
    let page = CommittedGraphPage::open(&erased, identity, limits, &mut cells)?;
    let row = page.record(0)?;
    assert!(row.frame.is_none());
    assert!(!row.semantic_applied);
    assert_eq!(row.phase, MessagePhase::Deleted);
    assert_eq!(row.parents, [epoch, zero]);
    Ok(())
}
