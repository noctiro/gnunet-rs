//! Service JOIN authority follows the committed membership snapshot.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert signed service transitions"
)]

#[cfg(feature = "std")]
use crate::archive::{ArchiveOriginalCell, ArchiveOriginals};
use crate::{
    archive::{
        ArchiveHistoryCell, CommittedGraphPage, CommittedGraphPageBytes, CommittedRoomHistory,
        GraphPageIdentity,
    },
    epoch::members::MemberArena,
    model::structural_core,
    *,
};
use core::num::NonZeroU64;
use gnunet_identity::SecretKey;
use gnunet_types::{AbsoluteTime, Error as Fault, RelativeTime};
use wire::{
    body::{Body, Text},
    keys::HpkePublicKey,
    padding,
    profile::Profile,
};
use zeroize::Zeroizing;

const PROFILE: Profile = Profile::LITTLE_255;
const FRAME_BYTES: usize = 512;

fn signer(seed: u8) -> Result<SecretKey, Error> {
    let mut bytes = Zeroizing::new([seed; 36]);
    bytes[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    Ok(SecretKey::from_serialized(&bytes[..])?)
}

fn bound_client<'id>(
    core: &mut Core<'id>,
    room: Room<'id>,
    signer: &SecretKey,
    id: ShortHash,
) -> Result<Source<'id>, Error> {
    let public = signer.public_key()?;
    let source = core.attach_source(
        room,
        SourceRole::Client,
        padding::Decode::Absent,
        Some(public),
    )?;
    core.bind_service_client(source, public, id)?;
    Ok(source)
}

fn receive_signed<'id>(
    core: &mut Core<'id>,
    source: Source<'id>,
    signer: &SecretKey,
    sender: &ShortHash,
    parent: &Hash,
    body: Body<'_>,
) -> Result<Hash, Error> {
    let frame = signed_frame(signer, sender, parent, body)?;
    core.receive_borrowed(
        source,
        ReceiveMeta {
            epoch: *parent,
            flags: 8,
            requested: false,
            sender_hash: None,
            context: None,
        },
        OriginalLayout::same(PROFILE),
        frame.expose(),
    )
}

fn signed_frame(
    signer: &SecretKey,
    sender: &ShortHash,
    parent: &Hash,
    body: Body<'_>,
) -> Result<SensitiveBuffer<FRAME_BYTES>, Error> {
    let mut frame = SensitiveBuffer::<FRAME_BYTES>::new();
    frame.encode_signed(
        signer,
        crypto::signature::SigningHeader {
            timestamp: AbsoluteTime::UNIX_EPOCH,
            sender_id: sender,
            previous: parent,
        },
        body,
        PROFILE,
        padding::Encode::Absent,
    )?;
    Ok(frame)
}

fn receive_join<'id>(
    core: &mut Core<'id>,
    source: Source<'id>,
    signer: &SecretKey,
    sender: &ShortHash,
    parent: &Hash,
) -> Result<Hash, Error> {
    receive_signed(
        core,
        source,
        signer,
        sender,
        parent,
        Body::Join {
            epoch: parent,
            public_key: wire::PublicKey::new(&signer.public_key()?)?,
            hpke_key: HpkePublicKey::new(&[0; 36])?,
        },
    )
}

struct Committed<'a>(&'a [u8]);

impl CommittedArchive for Committed<'_> {
    fn generation(&self) -> u64 {
        2
    }

    fn expose_committed(&self) -> &[u8] {
        self.0
    }
}

impl CommittedGraphPageBytes for Committed<'_> {
    fn expose_committed_page(&self) -> &[u8] {
        self.0
    }
}

#[test]
fn late_original_wakes_signed_children_and_body_references() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, Limits::default(), PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;

    let parent = Body::Text {
        text: Text::new(b"late original")?,
    };
    let frame = signed_frame(&signer, &id, &join, parent)?;
    let parent_hash = crypto::signature::message_hash(wire::message::Message::decode(
        frame.expose(),
        PROFILE,
        padding::Decode::Absent,
    )?);
    let child = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &parent_hash,
        Body::Text {
            text: Text::new(b"signed child")?,
        },
    )?;
    let deletion = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Deletion {
            hash: &parent_hash,
            delay: RelativeTime::from_micros(50),
        },
    )?;
    core.advance(room, 0)?;
    assert_eq!(
        core.message(room, &child)?.phase(),
        MessagePhase::AwaitingParents
    );
    assert_eq!(
        core.message(room, &deletion)?.phase(),
        MessagePhase::AwaitingEpoch
    );
    assert!(!core.has_ready_room_work(room)?);

    assert!(receive_signed(&mut core, source, &signer, &id, &join, parent)? == parent_hash);
    core.advance(room, 0)?;
    assert_eq!(core.message(room, &child)?.phase(), MessagePhase::Applied);
    assert_eq!(
        core.message(room, &deletion)?.phase(),
        MessagePhase::Applied
    );
    assert_eq!(
        core.message(room, &parent_hash)?.phase(),
        MessagePhase::Applied
    );
    assert_eq!(core.next_semantic_deadline(room)?, Some(50));
    let image = core.prepare_archive(8192)?.into_body();
    let mut restored_instance = Instance::new();
    let mut restored = Core::recover_archive(
        &mut restored_instance,
        &Committed(&image),
        Limits::default(),
        PROFILE,
        8192,
    )?
    .into_parts()
    .0;
    let restored_room = restored.retained_rooms().next().ok_or(Fault::NotFound)?;
    assert_eq!(restored.next_semantic_deadline(restored_room)?, Some(50));
    assert_eq!(restored.advance(restored_room, 49)?, 0);
    assert_eq!(restored.advance(restored_room, 50)?, 1);
    assert_eq!(
        restored.message(restored_room, &parent_hash)?.phase(),
        MessagePhase::Deleted
    );
    assert_eq!(restored.next_semantic_deadline(restored_room)?, None);
    Ok(())
}

#[test]
fn due_deletion_leaves_an_accepted_graph_fact() -> Result<(), Error> {
    let mut instance = Instance::new();
    let limits = Limits {
        work_per_turn: 1,
        ..Limits::default()
    };
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;
    let text = Body::Text {
        text: Text::new(b"queued original")?,
    };
    let frame = signed_frame(&signer, &id, &join, text)?;
    let original = crypto::signature::message_hash(wire::message::Message::decode(
        frame.expose(),
        PROFILE,
        padding::Decode::Absent,
    )?);
    let delete = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Deletion {
            hash: &original,
            delay: RelativeTime::from_micros(10),
        },
    )?;
    assert_eq!(
        receive_signed(&mut core, source, &signer, &id, &join, text)?,
        original
    );

    core.advance(room, 20)?;
    assert_eq!(core.message(room, &delete)?.phase(), MessagePhase::Applied);
    assert_eq!(core.message(room, &original)?.phase(), MessagePhase::Ready);
    assert_eq!(core.next_semantic_deadline(room)?, None);

    core.advance(room, 20)?;
    assert_eq!(
        core.message(room, &original)?.phase(),
        MessagePhase::Deleted
    );
    let row = core.rooms.get(room.slot)?;
    let at = row.find_node(&original).ok_or(Fault::NotFound)?;
    let node = row.history.get(at)?;
    assert!(node.epoch_indexed);
    assert!(node.sequence > 0);
    assert_eq!(node.deleted_by, Some(delete));
    Ok(())
}

#[test]
fn expiring_a_subscription_rechecks_retained_discourse_under_the_turn_budget() -> Result<(), Error>
{
    let mut instance = Instance::new();
    let limits = Limits {
        work_per_turn: 1,
        ..Limits::default()
    };
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;
    let discourse = [8; 32];
    let sub = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Subscription {
            discourse: &discourse,
            time: RelativeTime::from_micros(20),
            flags: 0,
        },
    )?;
    core.advance(room, 0)?;
    let talk = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &sub,
        Body::Talk {
            discourse: &discourse,
            data: wire::SensitiveBytes::new(b"retained talk"),
        },
    )?;
    core.advance(room, 0)?;
    let [first, second] = if sub < talk { [sub, talk] } else { [talk, sub] };
    assert!(!core.has_work(room)?);
    assert_eq!(core.next_semantic_deadline(room)?, Some(21));
    assert_eq!(core.advance(room, 20)?, 0);
    assert_eq!(core.advance(room, 21)?, 1);
    assert!(core.has_work(room)?);
    assert_eq!(core.message(room, &first)?.phase(), MessagePhase::Applied);
    assert_eq!(core.advance(room, 21)?, 1);
    assert_eq!(core.message(room, &first)?.phase(), MessagePhase::Deleted);
    assert_eq!(core.message(room, &second)?.phase(), MessagePhase::Applied);
    assert_eq!(core.advance(room, 21)?, 1);
    assert_eq!(core.message(room, &second)?.phase(), MessagePhase::Deleted);
    assert!(!core.has_work(room)?);
    assert_eq!(core.next_semantic_deadline(room)?, None);
    Ok(())
}

#[test]
fn signed_join_needs_budget_for_contact_session_and_epoch() -> Result<(), Error> {
    let mut instance = Instance::new();
    let limits = Limits::default();
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let hash = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.register_archive_ingress()?;
    while core.pop_event().is_some() {}

    let before = core.charged_bytes();
    let exact = before
        + size_of::<ContactCell>()
        + size_of::<SessionCell>()
        + size_of::<EpochCell>()
        + MemberArena::required_bytes(1)?;
    core.limits.total_bytes = exact - 1;
    assert_eq!(core.advance(room, 0), Err(Fault::Capacity.into()));
    assert_eq!(core.charged_bytes(), before);
    assert_eq!(core.contacts.len(), 0);
    assert_eq!(core.contacts.backed_slots(), 0);
    assert!(core.service_member(source)?.is_none());
    assert_eq!(core.rooms.get(room.slot)?.sessions.backed_slots(), 0);
    assert!(core.rooms.get(room.slot)?.find_epoch(&hash).is_none());
    assert!(!core.message(room, &hash)?.semantic_applied());
    while let Some(event) = core.pop_event() {
        assert!(!matches!(
            event,
            Event::ContactChanged(_) | Event::EpochChanged(_, _) | Event::MemberChanged(_, _)
        ));
    }

    core.limits.total_bytes = exact;
    core.advance(room, 0)?;
    assert_eq!(core.charged_bytes(), exact);
    assert_eq!(core.contacts.len(), 1);
    assert!(core.service_member(source)?.is_some());
    assert_eq!(core.epoch_members(room, &hash)?.len(), 1);
    assert_eq!(core.message(room, &hash)?.phase(), MessagePhase::Applied);
    Ok(())
}

#[test]
fn ready_originals_behind_blocked_frames_run_across_bounded_turns() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = Core::new(
        &mut instance,
        Mode::Service,
        Limits {
            sessions_per_room: 1,
            work_per_turn: 1,
            ..Limits::default()
        },
        PROFILE,
    )?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;
    while core.pop_event().is_some() {}

    let first = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Name {
            name: Text::new(b"held by the shared byte budget")?,
        },
    )?;
    let second = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Id { id: &[5; 32] },
    )?;
    let text = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Text {
            text: Text::new(b"independent ready original")?,
        },
    )?;
    core.register_archive_ingress()?;
    let held_by_another_owner = 128;
    core.charge(held_by_another_owner)?;
    core.limits.total_bytes = core.charged_bytes();

    for _ in 0..2 {
        assert_eq!(core.advance(room, 1)?, 1);
        assert!(!core.message(room, &text)?.semantic_applied());
    }
    assert_eq!(core.advance(room, 1)?, 1);
    assert!(core.message(room, &text)?.semantic_applied());

    // The next pass has only the same blocked originals. It must reach
    // quiescence, while preserving the original messages for a later wake.
    assert_eq!(core.advance(room, 1)?, 1);
    assert_eq!(core.advance(room, 1), Err(Fault::WouldBlock.into()));
    for hash in [first, second] {
        let message = core.message(room, &hash)?;
        assert!(!message.semantic_applied());
        assert!(message.original().is_some());
    }

    assert_eq!(core.advance(room, 1)?, 1); // NAME postponed again.
    core.release(held_by_another_owner)?;
    assert_eq!(core.advance(room, 1)?, 1);
    assert!(core.message(room, &first)?.semantic_applied());
    assert_eq!(core.advance(room, 1), Err(Fault::Capacity.into()));
    assert_eq!(core.service_client(source)?.1, id);
    Ok(())
}

#[test]
fn blocked_name_keeps_precedence_over_a_later_update_from_the_same_contact() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = Core::new(
        &mut instance,
        Mode::Service,
        Limits {
            work_per_turn: 1,
            ..Limits::default()
        },
        PROFILE,
    )?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;
    while core.pop_event().is_some() {}
    let first = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &join,
        Body::Name {
            name: Text::new(b"insufficient space for the first update")?,
        },
    )?;
    let later = receive_signed(
        &mut core,
        source,
        &signer,
        &id,
        &first,
        Body::Name {
            name: Text::new(b"new")?,
        },
    )?;
    core.limits.total_bytes = core.charged_bytes() + 3;
    let budget = core.limits.total_bytes;
    assert_eq!(core.advance(room, 1)?, 1);
    assert_eq!(core.advance(room, 1), Err(Fault::WouldBlock.into()));
    assert!(!core.message(room, &first)?.semantic_applied());
    assert!(!core.message(room, &later)?.semantic_applied());

    core.limits.total_bytes = budget + 128;
    assert_eq!(core.advance(room, 1)?, 1);
    assert_eq!(core.advance(room, 1)?, 1);
    let sender = core
        .message(room, &later)?
        .sender()
        .ok_or(Fault::NotFound)?;
    let contact = core.resolve_contact(sender)?.ok_or(Fault::NotFound)?;
    assert_eq!(core.contact_name(contact)?, Some(b"new".as_slice()));
    Ok(())
}

#[test]
fn service_only_retains_a_verified_original_with_space_for_its_epoch_index() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, Limits::default(), PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    let signer = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let public = signer.public_key()?;
    let zero = [0; 64];
    let frame = signed_frame(
        &signer,
        &id,
        &zero,
        Body::Join {
            epoch: &zero,
            public_key: wire::PublicKey::new(&public)?,
            hpke_key: HpkePublicKey::new(&[0; 36])?,
        },
    )?;
    let layout = OriginalLayout::same(PROFILE);
    let meta = ReceiveMeta {
        epoch: zero,
        flags: 0,
        requested: false,
        sender_hash: None,
        context: None,
    };
    let before = core.charged_bytes();
    let metadata = core.rooms.get(room.slot)?.history.minimum_extra_bytes()?;
    core.limits.total_bytes = before + metadata + frame.expose().len();
    assert_eq!(
        core.receive_borrowed(source, meta, layout, frame.expose()),
        Err(Fault::Capacity.into())
    );
    assert_eq!(core.charged_bytes(), before);
    assert_eq!(core.working_messages(room)?, 0);

    core.limits.total_bytes = Limits::default().total_bytes;
    let hash = core.receive_borrowed(source, meta, layout, frame.expose())?;
    core.limits.total_bytes = core.charged_bytes();
    core.register_archive_ingress()?;
    let row = core.rooms.get(room.slot)?;
    assert_eq!(row.alias(&hash), Some(hash));
    assert_eq!(row.sequence, 1);
    Ok(())
}

#[cfg(feature = "std")]
#[test]
fn blocked_id_change_yields_to_completion_until_the_old_session_commits() -> Result<(), Error> {
    const MAXIMUM: usize = 8192;
    let mut instance = Instance::new();
    let limits = Limits {
        sessions_per_room: 2,
        work_per_turn: 1,
        ..Limits::default()
    };
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let key = [1; 64];
    let room = core.room(key, None)?;
    let signer = signer(3)?;
    let (first, second, third) = ([3; 32], [4; 32], [5; 32]);
    let source = bound_client(&mut core, room, &signer, first)?;
    let join = receive_join(&mut core, source, &signer, &first, &[0; 64])?;
    core.advance(room, 0)?;
    while core.pop_event().is_some() {}
    let between = receive_signed(
        &mut core,
        source,
        &signer,
        &first,
        &join,
        Body::Text {
            text: Text::new(b"one more link before rotation")?,
        },
    )?;
    core.advance(room, 1)?;
    let rotation = receive_signed(
        &mut core,
        source,
        &signer,
        &first,
        &between,
        Body::Id { id: &second },
    )?;
    core.advance(room, 2)?;
    assert_eq!(core.working_sessions(room)?, 2);
    assert_eq!(core.service_client(source)?.1, second);
    assert!(
        core.members(room)?
            .any(|(_, _, id, phase)| { id == first && phase == SessionPhase::Closing })
    );
    while core.pop_event().is_some() {}

    let blocked = receive_signed(
        &mut core,
        source,
        &signer,
        &second,
        &rotation,
        Body::Id { id: &third },
    )?;
    let original = core.retained_id(room, &blocked)?.ok_or(Fault::NotFound)?;
    for _ in 0..2 {
        assert_eq!(core.advance(room, 3)?, 1);
        assert!(core.retained_needs_turn(original)?);
        assert!(!core.message(room, &blocked)?.semantic_applied());
    }
    assert_eq!(core.advance(room, 3), Err(Fault::Capacity.into()));
    assert_eq!(core.service_client(source)?.1, second);

    let mut flags = [false; 2];
    let selected: alloc::vec::Vec<_> = core.detachable_sessions(room, &mut flags)?.collect();
    assert_eq!(selected.len(), 1);
    let plan = core.begin_history_detachment(room, &[], &selected)?;
    let namespace = [13; 16];
    let identity = GraphPageIdentity::new(namespace, key, NonZeroU64::MIN, 0);
    let mut page = [0; 2048];
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let page = plan.prepare_page_into(identity, &mut page, no_cold)?;
    let mut working = [0; MAXIMUM];
    let mut ranges = [const { ArchiveOriginalCell::EMPTY }; 4];
    let working = plan.prepare_checkpoint_into(
        &mut working,
        &mut ArchiveOriginals::new(&mut ranges),
        no_cold,
    )?;
    plan.settle_resident()?;
    assert_eq!(core.working_sessions(room)?, 1);

    let working = Committed(working.expose());
    let page = Committed(page.expose());
    let pages = [CommittedGraphPage::open(&page, identity, limits, &mut [])?];
    let mut index = [ArchiveHistoryCell::EMPTY; 4];
    let history =
        CommittedRoomHistory::from_committed(&working, limits, MAXIMUM, &key, &mut index)?
            .ok_or(Fault::NotFound)?
            .with_detached_pages(&namespace, identity.emission(), &pages)?;
    while core.pop_event().is_some() {}
    core.advance_with_committed_history(room, 4, history)?;
    assert!(!core.retained_needs_turn(original)?);
    assert!(core.message(room, &blocked)?.semantic_applied());
    assert_eq!(core.service_client(source)?.1, third);
    Ok(())
}

#[cfg(feature = "std")]
#[test]
fn pending_key_rotation_follows_a_committed_intermediate_session() -> Result<(), Error> {
    const MAXIMUM: usize = 8192;
    let mut instance = Instance::new();
    let limits = Limits {
        sessions_per_room: 3,
        work_per_turn: 1,
        ..Limits::default()
    };
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer([9; 32])?;
    let key = [1; 64];
    let room = core.room(key, None)?;
    let member = signer(3)?;
    let public = member.public_key()?;
    let public_key = wire::PublicKey::new(&public)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &member, id)?;
    let join = receive_join(&mut core, source, &member, &id, &[0; 64])?;
    core.advance(room, 0)?;
    let mut tip = join;
    for seed in [21, 22, 23] {
        let mut hpke = [0; 36];
        hpke[4..].copy_from_slice(
            crypto::EcdheSecret::from_bytes([seed; 32])
                .public_key()
                .as_bytes(),
        );
        tip = receive_signed(
            &mut core,
            source,
            &member,
            &id,
            &tip,
            Body::Key {
                public_key,
                hpke_key: HpkePublicKey::new(&hpke)?,
            },
        )?;
    }
    for _ in 0..10 {
        while core.pop_event().is_some() {}
        match core.advance(room, 1) {
            Ok(_) => (),
            Err(Error::Protocol(Fault::Capacity)) => break,
            Err(error) => return Err(error),
        }
    }
    assert_eq!(core.working_sessions(room)?, 3);
    let attribution = core.message(room, &tip)?.sender().ok_or(Fault::NotFound)?;
    assert!(!core.message(room, &tip)?.semantic_applied());
    let mut flags = [false; 3];
    let selected: alloc::vec::Vec<_> = core.detachable_sessions(room, &mut flags)?.collect();
    assert_eq!(selected.len(), 1);
    let plan = core.begin_history_detachment(room, &[], &selected)?;
    let namespace = [13; 16];
    let identity = GraphPageIdentity::new(namespace, key, NonZeroU64::MIN, 0);
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let mut page_bytes = [0; 2048];
    let page = plan.prepare_page_into(identity, &mut page_bytes, no_cold)?;
    let mut working = [0; MAXIMUM];
    let mut ranges = [const { ArchiveOriginalCell::EMPTY }; 4];
    let working = plan.prepare_checkpoint_into(
        &mut working,
        &mut ArchiveOriginals::new(&mut ranges),
        no_cold,
    )?;
    plan.settle_resident()?;
    let page = Committed(page.expose());
    let pages = [CommittedGraphPage::open(&page, identity, limits, &mut [])?];
    let working = Committed(working.expose());
    let mut index = [ArchiveHistoryCell::EMPTY; 4];
    let history =
        CommittedRoomHistory::from_committed(&working, limits, MAXIMUM, &key, &mut index)?
            .ok_or(Fault::NotFound)?
            .with_detached_pages(&namespace, identity.emission(), &pages)?;
    while core.pop_event().is_some() {}
    core.advance_with_committed_history(room, 2, history)?;
    assert!(core.message(room, &tip)?.semantic_applied());
    assert_eq!(core.message(room, &tip)?.sender(), Some(attribution));
    assert_eq!(core.working_sessions(room)?, 3);
    Ok(())
}

#[test]
fn archive_restores_sparse_contact_and_session_authority() -> Result<(), Error> {
    const ROOM: Hash = [1; 64];
    const PEER: ShortHash = [9; 32];
    const MAXIMUM: usize = 8192;
    let limits = Limits {
        rooms: 2,
        sessions_per_room: 16,
        messages_per_room: 8,
        ..Limits::default()
    };
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer(PEER)?;
    let temporary = core.room([2; 64], None)?;
    let other = signer(4)?;
    let temporary_source = bound_client(&mut core, temporary, &other, [4; 32])?;
    receive_join(&mut core, temporary_source, &other, &[4; 32], &[0; 64])?;
    core.advance(temporary, 0)?;
    let room = core.room(ROOM, None)?;
    let signer = signer(3)?;
    let public = signer.public_key()?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &signer, id)?;
    let join = receive_join(&mut core, source, &signer, &id, &[0; 64])?;
    core.advance(room, 0)?;
    let original = core.service_member(source)?.ok_or(Fault::NotFound)?.slot;
    let text = Body::Text {
        text: Text::new(b"historical member")?,
    };
    let message = receive_signed(&mut core, source, &signer, &id, &join, text)?;
    core.advance(room, 0)?;
    let before = core.service_attribution(room, &message, None)?;
    let contact = core.rooms.get(room.slot)?.sessions.get(original)?.contact;
    assert_eq!(contact.index, 1);
    core.source_stopped(temporary_source)?;
    core.forget_room(temporary)?;
    assert!(core.contacts.slot_at(0).is_none());

    // Move the session before publication. The archive must use the author
    // identity even if the old working coordinate in a message is stale.
    let sparse = Slot {
        index: 9,
        generation: 7,
    };
    let budget = core.remaining_bytes();
    let row = core.rooms.get_mut(room.slot)?;
    let session = row.sessions.remove(original)?;
    let growth = row.sessions.reserve_restore(sparse.index + 1, budget)?;
    let owner = crate::graph::owner(&session);
    row.sessions
        .restore_entry(sparse.index, sparse.generation, session)?;
    row.sessions.finish_restore();
    let at = row.find_node(&message).ok_or(Fault::NotFound)?;
    assert!(row.history.get(at)?.auth.and_then(|auth| auth.session) == Some(original));
    core.charge(growth)?;
    let body = core.prepare_archive(MAXIMUM)?.into_body();

    let mut restored_instance = Instance::new();
    let (mut restored, _, _) = Core::recover_archive(
        &mut restored_instance,
        &Committed(&body),
        limits,
        PROFILE,
        MAXIMUM,
    )?
    .into_parts();
    let room = restored.retained_rooms().next().ok_or(Fault::NotFound)?;
    let row = restored.rooms.get(room.slot)?;
    assert_eq!(row.sessions.backed_slots(), sparse.index + 1);
    assert_eq!(row.sessions.plan_slot()?.key.index, 0);
    assert_eq!(restored.contacts.backed_slots(), contact.index + 1);
    assert_eq!(restored.contacts.plan_slot()?.key.index, 0);
    assert_eq!(restored.contacts.get(contact)?.key, public);
    let session = row.sessions.get(sparse)?;
    assert!(session.archived);
    assert_eq!(session.phase, SessionPhase::Completed);
    assert!(crate::graph::owner(session) == owner);
    let after = restored.service_attribution(room, &message, None)?;
    assert!(after.source.is_none());
    assert!(after.member.is_some_and(|member| member.slot == sparse));
    assert_eq!(after.sender, before.sender);
    assert_eq!(after.context, before.context);
    assert_eq!(restored.historical_member_id(room, &public)?, Some(id));

    restored.configure_local_peer(PEER)?;
    let source = bound_client(&mut restored, room, &signer, id)?;
    assert!(restored.service_member(source)?.is_none());
    let next = receive_signed(&mut restored, source, &signer, &id, &message, text)?;
    restored.advance(room, 0)?;
    assert_eq!(
        restored.message(room, &next)?.phase(),
        MessagePhase::Applied
    );
    assert!(
        restored
            .service_member(source)?
            .is_some_and(|member| member.slot == sparse)
    );
    assert!(restored.service_may_read(source, &message)?);
    Ok(())
}

#[test]
fn signed_child_advances_against_its_detached_predecessor() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    let room_key = [37; 64];
    core.mode = Mode::Service;
    core.configure_local_peer([9; 32])?;
    let room = core.room(room_key, None)?;
    let member = signer(3)?;
    let id = [3; 32];
    let source = bound_client(&mut core, room, &member, id)?;
    let join = receive_join(&mut core, source, &member, &id, &[0; 64])?;
    core.advance(room, 0)?;
    let mut text = |parent: &Hash, bytes: &[u8]| {
        receive_signed(
            &mut core,
            source,
            &member,
            &id,
            parent,
            Body::Text {
                text: Text::new(bytes)?,
            },
        )
    };
    let predecessor = text(&join, b"old text")?;
    let _working_frontier = text(&predecessor, b"current frontier")?;
    core.advance(room, 0)?;

    let namespace = [17; 16];
    let identity = GraphPageIdentity::new(namespace, room_key, NonZeroU64::MIN, 0);
    let mut bytes = [0; 2048];
    let prepared =
        core.prepare_graph_page_into(room, identity, &[predecessor], &mut bytes, |_, _| {
            Err(Fault::Conflict.into())
        })?;
    let page = Committed(prepared.expose());
    let mut index = [ArchiveHistoryCell::EMPTY];
    let pages = [CommittedGraphPage::open(
        &page,
        identity,
        core.limits,
        &mut index,
    )?];
    {
        // Model the split only after writing the exact original into its page.
        let working = core.rooms.get_mut(room.slot)?;
        let slot = working.find_node(&predecessor).ok_or(Fault::NotFound)?;
        working.history.remove(slot)?;
        working.remove_alias(&predecessor)?;
    }
    let checkpoint = core.prepare_archive(8192)?.into_body();
    let checkpoint = Committed(&checkpoint);
    let mut index = [ArchiveHistoryCell::EMPTY; 2];
    let history = CommittedRoomHistory::from_committed(
        &checkpoint,
        core.limits,
        8192,
        &room_key,
        &mut index,
    )?
    .ok_or(Fault::NotFound)?
    .with_detached_pages(&namespace, identity.emission(), &pages)?;
    while core.pop_event().is_some() {}

    let child = receive_signed(
        &mut core,
        source,
        &member,
        &id,
        &predecessor,
        Body::Text {
            text: Text::new(b"new text on an old branch")?,
        },
    )?;
    core.advance_with_committed_history(room, 0, history)?;
    let applied = core.message(room, &child)?;
    assert!(applied.history_complete());
    assert_eq!(applied.phase(), MessagePhase::Applied);
    assert_eq!(*applied.epoch(), join);
    let working = core.rooms.get(room.slot)?;
    assert!(working.alias(&predecessor).is_none());
    assert_eq!(working.missing.len(), 0);
    Ok(())
}

#[test]
fn signed_detached_delete_preserves_its_timer_and_erases_only_the_target() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    let room_key = [39; 64];
    core.mode = Mode::Service;
    core.configure_local_peer([9; 32])?;
    let room = core.room(room_key, None)?;
    let alice = signer(3)?;
    let alice_id = [3; 32];
    let alice_source = bound_client(&mut core, room, &alice, alice_id)?;
    let join = receive_join(&mut core, alice_source, &alice, &alice_id, &[0; 64])?;
    core.advance(room, 0)?;
    let text = Body::Text {
        text: Text::new(b"detached payload")?,
    };
    let target = receive_signed(&mut core, alice_source, &alice, &alice_id, &join, text)?;
    let sibling = receive_signed(&mut core, alice_source, &alice, &alice_id, &target, text)?;
    core.advance(room, 0)?;
    let bob = signer(4)?;
    let bob_id = [4; 32];
    let bob_source = bound_client(&mut core, room, &bob, bob_id)?;
    let bob_join = receive_signed(
        &mut core,
        bob_source,
        &bob,
        &bob_id,
        &sibling,
        Body::Join {
            epoch: &join,
            public_key: wire::PublicKey::new(&bob.public_key()?)?,
            hpke_key: HpkePublicKey::new(&[0; 36])?,
        },
    )?;
    core.advance(room, 0)?;

    let namespace = [22; 16];
    let mut hashes = [target, sibling];
    hashes.sort_unstable();
    let identity = GraphPageIdentity::new(namespace, room_key, NonZeroU64::MIN, 0);
    let mut bytes = [0; 4096];
    let prepared = core.prepare_graph_page_into(room, identity, &hashes, &mut bytes, |_, _| {
        Err(Fault::Conflict.into())
    })?;
    let page = Committed(prepared.expose());
    let mut index = [ArchiveHistoryCell::EMPTY; 2];
    let pages = [CommittedGraphPage::open(
        &page,
        identity,
        core.limits,
        &mut index,
    )?];
    let original = pages[0].get(&target)?.ok_or(Fault::NotFound)?;
    let neighbor = pages[0].get(&sibling)?.ok_or(Fault::NotFound)?;
    {
        // The native settlement is separate; model its result for this test.
        let working = core.rooms.get_mut(room.slot)?;
        for hash in hashes {
            let slot = working.find_node(&hash).ok_or(Fault::NotFound)?;
            working.history.remove(slot)?;
            working.remove_alias(&hash)?;
        }
    }
    let checkpoint = core.prepare_archive(8192)?.into_body();
    let checkpoint = Committed(&checkpoint);
    let mut index = [ArchiveHistoryCell::EMPTY; 8];
    let history = CommittedRoomHistory::from_committed(
        &checkpoint,
        core.limits,
        8192,
        &room_key,
        &mut index,
    )?
    .ok_or(Fault::NotFound)?
    .with_detached_pages(&namespace, identity.emission(), &pages)?;
    while core.pop_event().is_some() {}

    let deletion = Body::Deletion {
        hash: &target,
        delay: RelativeTime::from_micros(75),
    };
    let unauthorized = receive_signed(&mut core, bob_source, &bob, &bob_id, &bob_join, deletion)?;
    let mut mutation = None;
    core.advance_with_detached_deletion(room, 0, history, &mut mutation)?;
    assert!(mutation.is_none());
    assert_eq!(
        core.message(room, &unauthorized)?.phase(),
        MessagePhase::Rejected
    );
    while core.pop_event().is_some() {}

    let authorized = receive_signed(
        &mut core,
        alice_source,
        &alice,
        &alice_id,
        &bob_join,
        deletion,
    )?;
    assert!(matches!(
        core.advance_with_committed_history(room, 0, history),
        Err(Error::Protocol(Fault::WouldBlock))
    ));
    core.advance_with_detached_deletion(room, 0, history, &mut mutation)?;
    assert_eq!(
        core.message(room, &authorized)?.phase(),
        MessagePhase::Applied
    );
    let mutation = mutation.ok_or(Fault::NotReady)?;
    assert_eq!(mutation.target(), &target);
    assert!(!mutation.erases_original());
    assert!(matches!(
        core.message(room, &target),
        Err(Error::Protocol(Fault::NotFound))
    ));

    let next = identity.emission().saturating_add(1);
    let scheduled = GraphPageIdentity::new(namespace, room_key, next, 0);
    let mut scheduled_bytes = [0; 4096];
    let prepared = history.prepare_detached_deletion(&mutation, scheduled, &mut scheduled_bytes)?;
    let page = Committed(prepared.expose());
    let mut index = [ArchiveHistoryCell::EMPTY; 2];
    let pages = [CommittedGraphPage::open(
        &page,
        scheduled,
        core.limits,
        &mut index,
    )?];
    let checkpoint = core.prepare_archive(8192)?.into_body();
    let checkpoint = Committed(&checkpoint);
    let mut index = [ArchiveHistoryCell::EMPTY; 8];
    let history = CommittedRoomHistory::from_committed(
        &checkpoint,
        core.limits,
        8192,
        &room_key,
        &mut index,
    )?
    .ok_or(Fault::NotFound)?
    .with_detached_pages(&namespace, next, &pages)?;
    assert_eq!(history.next_detached_deletion(), Some(75));
    assert!(history.expire_detached_deletion(74)?.is_none());
    assert_eq!(
        pages[0].get(&target)?.ok_or(Fault::NotFound)?.original(),
        original.original()
    );
    let expiry = history
        .expire_detached_deletion(75)?
        .ok_or(Fault::NotReady)?;
    assert!(expiry.erases_original());

    let final_id = GraphPageIdentity::new(namespace, room_key, next.saturating_add(1), 0);
    let mut final_bytes = [0; 4096];
    assert!(matches!(
        history.prepare_detached_deletion(&mutation, final_id, &mut final_bytes),
        Err(Error::Protocol(Fault::StaleGeneration))
    ));
    let prepared = history.prepare_detached_deletion(&expiry, final_id, &mut final_bytes)?;
    let page = Committed(prepared.expose());
    let mut index = [ArchiveHistoryCell::EMPTY; 2];
    let page = CommittedGraphPage::open(&page, final_id, core.limits, &mut index)?;
    let deleted = page.get(&target)?.ok_or(Fault::NotFound)?;
    let retained = page.get(&sibling)?.ok_or(Fault::NotFound)?;
    assert_eq!(deleted.phase(), MessagePhase::Deleted);
    assert_eq!(deleted.sequence(), original.sequence());
    assert_eq!(deleted.parents(), original.parents());
    assert!(deleted.original().is_none());
    assert_eq!(retained.original(), neighbor.original());
    assert_eq!(retained.sequence(), neighbor.sequence());
    Ok(())
}

#[test]
fn fixed_epoch_capacity_cannot_activate_a_joining_signer() -> Result<(), Error> {
    let mut members = [EpochMemberCell::empty(); 1];
    let mut instance = Instance::new();
    let mut core = Core::new(
        &mut instance,
        Mode::Service,
        Limits {
            rooms: 1,
            contacts: 2,
            sources_per_room: 2,
            sessions_per_room: 2,
            messages_per_room: 4,
            epochs_per_room: 2,
            groups_per_epoch: 1,
            subscriptions_per_room: 1,
            operations_per_room: 1,
            missing_per_room: 1,
            events: 16,
            own_signers: 1,
            nonce_per_epoch: 1,
            frame_bytes: FRAME_BYTES,
            name_bytes: 32,
            work_per_turn: 4,
            ..Limits::default()
        },
        PROFILE,
    )?;
    core.configure_local_peer([9; 32])?;
    let room = core.room([1; 64], None)?;
    // Hold all other quotas constant and exhaust the actual fixed snapshot arena.
    let room_slot = core.check_room(room)?;
    core.charge(MemberArena::required_bytes(members.len())?)?;
    core.rooms.get_mut(room_slot)?.member_arena = MemberArena::fixed(&mut members);

    let first = signer(3)?;
    let first_id = [3; 32];
    let first_source = bound_client(&mut core, room, &first, first_id)?;
    let parent = receive_join(&mut core, first_source, &first, &first_id, &[0; 64])?;
    core.advance(room, 0)?;
    assert!(core.service_member(first_source)?.is_some());
    assert_eq!(core.epoch_members(room, &parent)?.len(), 1);
    while core.pop_event().is_some() {}

    let second = signer(4)?;
    let second_id = [4; 32];
    let second_source = bound_client(&mut core, room, &second, second_id)?;
    let join = receive_join(&mut core, second_source, &second, &second_id, &parent)?;
    assert_eq!(core.advance(room, 1), Err(Fault::Capacity.into()));
    assert!(core.service_member(second_source)?.is_none());
    assert!(!core.service_may_read(second_source, &parent)?);
    assert!(core.service_attribution(room, &join, None).is_err());
    assert!(!core.message(room, &join)?.semantic_applied());
    assert_eq!(core.epoch_members(room, &parent)?.len(), 1);
    while let Some(event) = core.pop_event() {
        assert!(!matches!(
            event,
            Event::MemberChanged(_, SessionPhase::Active)
        ));
    }

    let name = receive_signed(
        &mut core,
        second_source,
        &second,
        &second_id,
        &join,
        Body::Name {
            name: Text::new(b"pending signer")?,
        },
    )?;
    assert_eq!(
        core.message(room, &name)?.phase(),
        MessagePhase::AwaitingSender
    );

    let authenticated = receive_signed(
        &mut core,
        first_source,
        &first,
        &first_id,
        &parent,
        Body::Name {
            name: Text::new(b"active signer")?,
        },
    )?;
    assert!(matches!(
        core.prepare_archive(8192),
        Err(Error::Protocol(Fault::WouldBlock))
    ));
    let queue = |core: &Core<'_>| {
        let history = &core.rooms.get(room_slot)?.history;
        Ok::<_, Error>([
            history.ready_at(0),
            history.ready_at(1),
            history.ready_at(2),
        ])
    };
    let original_order = queue(&core)?;
    core.register_archive_ingress()?;
    assert!(
        queue(&core)? == original_order,
        "registration must keep ready order"
    );
    assert!(!core.message(room, &authenticated)?.semantic_applied());
    assert!(!core.message(room, &join)?.semantic_applied());
    assert!(core.service_member(second_source)?.is_none());
    assert_eq!(core.service_message_epoch(room, &authenticated)?, parent);
    assert_eq!(
        core.message(room, &name)?.phase(),
        MessagePhase::AwaitingSender
    );
    let prepared = core.prepare_archive(8192)?;
    core.register_archive_ingress()?;
    assert!(prepared.into_body() == core.prepare_archive(8192)?.into_body());
    assert!(core.advance(room, 2)? > 0);
    assert!(core.message(room, &authenticated)?.semantic_applied());
    Ok(())
}
