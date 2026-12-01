//! Single structural model. Arrays are explicitly public mock metadata, not
//! private keys, generated keys, signatures, digests or cryptographic fixtures.
//! This source calls no crypto, I/O, key provider or native implementation.
use crate::{graph::*, room_storage::RoomDirectory, slots::Slots, state::*, *};
use alloc::vec::Vec;
use wire::{envelope::Kind, padding, profile::Profile};
fn limits() -> Limits {
    Limits {
        rooms: 2,
        contacts: 8,
        sources_per_room: 4,
        sessions_per_room: 8,
        messages_per_room: 16,
        epochs_per_room: 8,
        groups_per_epoch: 4,
        subscriptions_per_room: 8,
        operations_per_room: 8,
        events: 32,
        missing_per_room: 8,
        nonce_per_epoch: 16,
        work_per_turn: 8,
        ..Limits::default()
    }
}
pub(super) fn structural_core<'id>(instance: &'id mut Instance) -> Result<Core<'id>, Error> {
    let limits = limits();
    let rooms = RoomDirectory::owned(limits.rooms)?;
    let contacts = ContactTable::owned(limits.contacts);
    let events = EventQueue::new(limits.events)?;
    let used = rooms.bytes()? + contacts.bytes()? + events.bytes()?;
    Ok(Core {
        instance: Brand::new(instance),
        limits,
        profile: Profile::LITTLE_255,
        mode: Mode::Client,
        rooms,
        contacts,
        names: ByteStore::Heap,
        events,
        frames: FrameStore::default(),
        work: ByteStore::Heap,
        ancestry: None,
        room_partitions: None,
        used,
        anonymous: [0; 36],
        local_peer: None,
        own_signers: SignerTable::new(),
    })
}

pub(super) fn insert_contact_fixture(core: &mut Core<'_>, row: ContactRow) -> Result<ContactKey, Error> {
    let mut budget = crate::storage::RetainedBudget::new(&mut core.used, core.limits.total_bytes);
    let admission = core.contacts.prepare_admission(budget.remaining())?;
    budget.charge(admission.bytes())?;
    Ok(admission.insert(row))
}

pub(super) fn insert_session_fixture(
    core: &mut Core<'_>,
    room: Slot,
    session: SessionRow,
) -> Result<Slot, Error> {
    let mut budget = crate::storage::RetainedBudget::new(&mut core.used, core.limits.total_bytes);
    core.rooms
        .get_mut(room)?
        .sessions
        .admit(session, &mut budget)
}

pub(super) fn member_auth_fixture(
    core: &mut Core<'_>,
    room: Slot,
    public: PublicKey,
) -> Result<Authentication, Error> {
    let contact = insert_contact_fixture(
        core,
        ContactRow {
            key: public,
            name: None,
            anonymous_context: None,
            local: false,
            canonical: true,
        },
    )?;
    let mut member = session(1, 1)?;
    member.contact = contact;
    member.public = public;
    member.hpke = [0; 36];
    member.first_bound = [0; 64];
    member.last_bound = [0; 64];
    let auth = owner(&member);
    let session = insert_session_fixture(core, room, member)?;
    core.rooms.get_mut(room)?.lineage = 1;
    Ok(Authentication {
        owner: Some(auth),
        session: Some(session),
        public,
        peer: None,
    })
}
fn mock_source<'id>(brand: Brand<'id>) -> Source<'id> {
    let slot = Slot {
        index: 0,
        generation: 1,
    };
    Source {
        core: brand,
        room: slot,
        slot,
    }
}
const MOCK_CONTACT: ContactKey = ContactKey {
    index: 0,
    generation: core::num::NonZeroU64::MIN,
};
pub(super) fn session(lineage: u64, generation: u64) -> Result<SessionRow, Error> {
    Ok(SessionRow {
        contact: MOCK_CONTACT,
        id: [2; 32],
        public: [3; 36],
        hpke: [4; 36],
        entry_hpke: [0; 36],
        key: crate::state::SessionKey::from_parts(lineage, generation)?,
        known_from: 1,
        phase: SessionPhase::Active,
        archived: false,
        historical_phase: SessionPhase::Active,
        first_bound: [1; 64],
        last_bound: [2; 64],
        transition: None,
        completed_at: None,
    })
}
pub(super) fn node<'id>(
    brand: Brand<'id>,
    hash: u8,
    parent: u8,
    lineage: u64,
    generation: u64,
    sequence: u64,
) -> Result<Node, Error> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(8)
        .map_err(|_| gnunet_types::Error::Capacity)?;
    bytes.extend_from_slice(b"PUBLIC!!");
    Ok(Node {
        hash: [hash; 64],
        origin: NodeOrigin::from_source(mock_source(brand), SourceRole::Client),
        layout: OriginalLayout::same(Profile::LITTLE_255),
        cipher_layout: None,
        plain_layout: None,
        transcript_layout: None,
        identifier_order: None,
        resume_pending: false,
        meta: ReceiveMeta {
            epoch: [0; 64],
            flags: 8,
            requested: false,
            sender_hash: None,
            context: None,
        },
        phase: MessagePhase::Applied,
        frame: Some(OwnedBytes::new(zeroize::Zeroizing::new(bytes)).into()),
        plaintext: None,
        auth: Some(Authentication {
            owner: Some(Owner {
                contact: MOCK_CONTACT,
                session: crate::state::SessionKey::from_parts(lineage, generation)?,
            }),
            session: None,
            public: [3; 36],
            peer: None,
        }),
        padding: padding::Decode::Absent,
        semantic_applied: true,
        complete: false,
        parents: [[parent; 64], [0; 64]],
        references: [[0; 64]; 3],
        frontier_applied: true,
        frontier_recent: true,
        epoch: [0; 64],
        epoch_indexed: true,
        kind: Kind::TEXT,
        semantic_kind: Kind::TEXT,
        timestamp: 10,
        sequence,
        work: Default::default(),
        requested: false,
        delete_at: None,
        deleted_by: None,
        discourse: None,
        local_sent: false,
        transcript: None,
        private_recipient: None,
        recipient: None,
    })
}
fn write_original<'id>(core: &mut Core<'id>, room: Room<'id>) -> Result<Binding<'id>, Error> {
    let Work::Wire { binding, frame, .. } =
        core.take_work(room)?.ok_or(gnunet_types::Error::NotReady)?
    else {
        return Err(gnunet_types::Error::Conflict.into());
    };
    core.write_progress(binding, frame.expose().len(), true)?;
    Ok(binding)
}
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Public causal-fork metadata assertions"
)]
fn frontier_keeps_predecessor_and_epoch_on_the_same_branch() -> Result<(), Error> {
    let mut instance = Instance::new();
    let core = structural_core(&mut instance)?;
    let mut room = RoomRow::new([1; 64], None, limits(), Profile::LITTLE_255)?;
    let mut first = node(core.instance, 1, 0, 1, 1, 1)?;
    first.epoch = [11; 64];
    let first = room.insert_node(first)?;
    let mut concurrent = node(core.instance, 2, 0, 1, 1, 2)?;
    concurrent.epoch = [22; 64];
    let concurrent = room.insert_node(concurrent)?;
    room.update_frontier(first, Mode::Client)?;
    room.update_frontier(concurrent, Mode::Client)?;
    assert_eq!(room.history.frontier().len(), 2);
    assert!(room.history.frontier().contains(&[1; 64]));
    assert_eq!(room.last_message, [2; 64]);
    assert_eq!(room.current_epoch, [22; 64]);
    Ok(())
}
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "One public structural model asserts ownership and table invariants with fallible setup"
)]
fn bounded_original_state_model() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    let brand = core.instance;
    // Actual slots reject a retired original generation.
    let mut slots = Slots::new(1)?;
    let old = slots.insert(7u32).map_err(|(e, _)| e)?;
    assert_eq!(slots.remove(old)?, 7);
    let new = slots.insert(9u32).map_err(|(e, _)| e)?;
    assert!(old != new);
    assert!(slots.get(old).is_err());
    let mut room = RoomRow::new([1; 64], None, limits(), Profile::LITTLE_255)?;
    let root = room.insert_node(node(brand, 1, 0, 1, 1, 1)?)?;
    let tail = room.insert_node(node(brand, 2, 1, 1, 1, 2)?)?;
    assert!(!room.graph_complete(tail, None)?);
    assert!(room.graph_complete(root, None)?);
    room.history.get_mut(root)?.complete = true;
    assert!(room.graph_complete(tail, None)?);
    room.history.get_mut(tail)?.complete = true;
    // Ownership flows only along an actual successor lineage, never because
    // another session happens to have the same public mock key/contact.
    assert!(owns(&session(1, 2)?, room.history.get(root)?));
    assert!(!owns(&session(2, 2)?, room.history.get(root)?));
    let mut future = node(brand, 3, 2, 1, 2, 3)?;
    assert!(!owns(&session(1, 1)?, &future));
    future.sequence = 0;
    assert!(!known(&session(1, 2)?, &future));
    // A deleted original preserves author/links and does not block descendants.
    room.history.get_mut(tail)?.complete = false;
    room.history.enqueue(tail)?;
    assert!(room.erase_message(&mut FrameStore::default(), tail, Some([4; 64]))? > 0);
    room.history.enqueue(tail)?;
    assert!(room.history.dequeue()? == Some(tail));
    assert!(room.history.dequeue()?.is_none());
    assert!(room.history.get(tail)?.frame.is_none());
    assert!(room.history.get(tail)?.auth.is_some());
    assert!(room.graph_complete(tail, None)?);
    let mut closing = session(1, 2)?;
    closing.phase = SessionPhase::Closing;
    let s = room.sessions.prepare_admission(usize::MAX)?.insert(closing);
    room.sequence = 3;
    room.schedule_completion(s)?;
    let mut charged = 0;
    let mut budget = crate::storage::RetainedBudget::new(&mut charged, usize::MAX);
    for _ in 0..8 {
        let _completion = room.complete_session_step(None, &mut budget)?;
    }
    assert_eq!(room.sessions.get(s)?.phase, SessionPhase::Completed);
    room.subscriptions.admit(
        Subscription {
            contact: MOCK_CONTACT,
            discourse: [5; 32],
            lineage: 1,
            start: 10,
            end: 20,
            keep_alive: false,
            duration: 10,
            renew_at: None,
            renew_operation: None,
        },
        &mut budget,
    )?;
    assert!(room.subscription_covers(1, &[5; 32], 10));
    assert!(room.subscription_covers(1, &[5; 32], 20));
    assert!(!room.subscription_covers(1, &[5; 32], 21));
    assert!(!room.subscription_covers(2, &[5; 32], 15));
    let mut id = [0; 32];
    id[0] = 7;
    assert_eq!(
        crate::epoch::identifier(Profile::LITTLE_255, &id),
        (true, 3)
    );
    id[0] = 0x83;
    assert_eq!(crate::epoch::identifier(Profile::BIG_255, &id), (true, 3));
    // Original source generations and exact metadata budget are exercised
    // through production public operations, with explicit mock native facts.
    let initial = core.charged_bytes();
    let room = core.room([1; 64], None)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    core.create_submitted(source)?;
    core.on_notification(
        source,
        wire::Response::MemberId {
            key: &[1; 64],
            id: &[2; 32],
            reset: 1,
        },
        10,
    )?;
    core.on_notification(
        source,
        wire::Response::MemberId {
            key: &[1; 64],
            id: &[3; 32],
            reset: 0,
        },
        11,
    )?;
    let row = core.rooms.get(source.room)?.sources.get(source.slot)?;
    assert_eq!(row.member_id, Some([2; 32]));
    assert_eq!(row.pending_member_id, Some([3; 32]));
    core.source_stopped(source)?;
    let replacement =
        core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    assert!(source != replacement);
    assert!(core.create_submitted(source).is_err());
    core.source_cancelled(replacement)?;
    core.forget_room(room)?;
    assert_eq!(core.charged_bytes(), initial);
    // A modeled whole CLOSE and its exact notification retire one room lease,
    // without pretending the shared physical client source has been stopped.
    let room = core.room([1; 64], None)?;
    let other_room = core.room([2; 64], None)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    let other_source = core.attach_source(
        other_room,
        SourceRole::Client,
        padding::Decode::Absent,
        None,
    )?;
    core.create_submitted(source)?;
    core.create_submitted(other_source)?;
    let open = core.open(source, 100)?;
    let open_binding = write_original(&mut core, room)?;
    assert_eq!(open_binding.operation(), open);
    assert_eq!(open_binding.source(), source);
    let notification_room = wire::Room {
        door: &[0; 32],
        key: &[1; 64],
        previous: &[0; 64],
        epoch: &[0; 64],
    };
    core.on_notification(source, wire::Response::Open(notification_room), 20)?;
    core.retire_operation(open)?;
    while core.pop_event().is_some() {}
    let missing = core.request_missing(source, [42; 64], 20, 100)?;
    assert_eq!(missing.observation().index(), open.observation().index());
    assert_ne!(
        missing.observation().generation(),
        open.observation().generation()
    );
    assert!(matches!(
        core.write_progress(open_binding, 0, false),
        Err(Error::Protocol(gnunet_types::Error::StaleGeneration))
    ));
    assert_eq!(write_original(&mut core, room)?.operation(), missing);
    let close = core.close(source, 100)?;
    assert_eq!(write_original(&mut core, room)?.operation(), close);
    assert!(core.retire_room_lease(source, close, None).is_err());
    core.on_notification(source, wire::Response::Close(notification_room), 21)?;
    assert!(core.retire_room_lease(other_source, close, None).is_err());
    let charged = core.charged_bytes();
    // An unrelated whole-written GET is neither a LEAVE nor settled debt.
    assert!(
        core.retire_room_lease(source, close, Some(missing))
            .is_err()
    );
    assert!(core.retire_room_lease(source, close, None).is_err());
    assert!(core.check_source(source).is_ok());
    assert_eq!(core.charged_bytes(), charged);
    core.on_notification(
        source,
        wire::Response::Missing {
            key: &[1; 64],
            hash: &[42; 64],
        },
        22,
    )?;
    core.retire_operation(missing)?;
    let events = core.events.len();
    core.retire_room_lease(source, close, None)?;
    assert_eq!(core.events.len(), events);
    assert!(core.check_source(source).is_err());
    assert!(core.check_source(other_source).is_ok());
    assert_eq!(core.phase(other_room)?, RoomPhase::Detached);
    assert!(core.operation_phase(close).is_err());
    let mut public = [0x42; 36];
    public[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    core.configure_reopen(room, public)?;
    assert!(core.local_member(room)?.is_none());
    let reopened = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    assert!(reopened != source);
    core.source_cancelled(reopened)?;
    core.source_stopped(other_source)?;
    core.forget_room(room)?;
    core.forget_room(other_room)?;
    assert_eq!(core.charged_bytes(), initial);
    // Service hooks below use only explicit public modeled metadata. No local
    // signature commit, message authentication or real PILS provider is called.
    let room = core.room([3; 64], None)?;
    assert!(
        core.attach_source(
            room,
            SourceRole::ServiceSigner([4; 32]),
            padding::Decode::Absent,
            None
        )
        .is_err()
    );
    core.mode = Mode::Service;
    core.local_peer = Some([4; 32]);
    assert!(
        core.attach_source(
            room,
            SourceRole::ServiceSigner([5; 32]),
            padding::Decode::Absent,
            None
        )
        .is_err()
    );
    let signer = core.attach_source(
        room,
        SourceRole::ServiceSigner([4; 32]),
        padding::Decode::Absent,
        None,
    )?;
    core.release_service_signer(signer)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    assert!(core.service_client(source).is_err());
    let mut old_public = public;
    old_public[35] = 0x43;
    let mut current = session(1, 2)?;
    current.public = public;
    insert_session_fixture(&mut core, room.slot, current)?;
    let mut previous = session(1, 1)?;
    previous.public = old_public;
    previous.phase = SessionPhase::Closing;
    previous.transition = Some(crate::state::SessionTransition {
        anchor: [2; 64],
    });
    insert_session_fixture(&mut core, room.slot, previous)?;
    // An actual KEY successor retains ID2; its predecessor is history, not a
    // different current principal that can block the new public key's reopen.
    core.bind_service_client(source, public, [2; 32])?;
    let conflicting =
        core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    assert!(
        core.bind_service_client(conflicting, old_public, [2; 32])
            .is_err()
    );
    assert_eq!(core.service_client(source)?, (public, [2; 32]));
    let mut completed = session(2, 1)?;
    completed.id = [3; 32];
    completed.public = old_public;
    completed.phase = SessionPhase::Completed;
    insert_session_fixture(&mut core, room.slot, completed)?;
    core.propose_service_client_id(source, [3; 32])?;
    assert_eq!(core.service_client(source)?, (public, [2; 32]));
    core.release_service_client(conflicting)?;
    core.release_service_client(source)?;
    core.forget_room(room)?;
    assert_eq!(core.charged_bytes(), initial);
    // No model data is presented as a valid message/crypto proof.
    Ok(())
}

mod dependencies;
mod events;
mod history;
