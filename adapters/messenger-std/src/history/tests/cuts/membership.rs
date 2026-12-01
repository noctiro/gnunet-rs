use super::*;
use crate::core::{
    HistoryWorkspace, MessagePhase, PublicKey, ServiceLocalHistory, ServiceLocalHistoryMatch,
    ShortHash,
    wire::{self, body::Text, keys::HpkePublicKey},
};

struct Member<'id> {
    signer: EddsaPrivateKey,
    public: PublicKey,
    source: Source<'id>,
}

impl<'id> Member<'id> {
    fn attach(
        core: &mut core::Core<'id>,
        room: Room<'id>,
        seed: u8,
        id: ShortHash,
    ) -> Result<Self, Error> {
        let signer = EddsaPrivateKey::from_seed([seed; 32]);
        let mut public = [0; 36];
        public[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
        public[4..].copy_from_slice(signer.public_key().as_bytes());
        let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
        core.bind_service_client(source, public, id)?;
        Ok(Self {
            signer,
            public,
            source,
        })
    }

    fn submit(
        &self,
        core: &mut core::Core<'id>,
        history: &mut History,
        room: Room<'id>,
        body: Body<'_>,
        at: u64,
    ) -> Result<Hash, Error> {
        let (_, id) = core.service_client(self.source)?;
        let state = core.service_state(room)?;
        let mut body_bytes = Zeroizing::new([0; 256]);
        let len = body
            .encode(PROFILE, &mut body_bytes[..])
            .map_err(core::Error::from)?;
        let mut raw = Zeroizing::new([0; 512]);
        let len = encode_signed_peer(
            &self.signer,
            SigningHeader {
                timestamp: AbsoluteTime::from_micros(at),
                sender_id: &id,
                previous: &state.previous,
            },
            body.kind(),
            SensitiveBytes::new(&body_bytes[..len]),
            PROFILE,
            padding::Encode::Absent,
            &mut raw[..],
        )
        .map_err(core::Error::from)?;
        let meta = ReceiveMeta {
            epoch: state.epoch,
            flags: 0,
            requested: false,
            sender_hash: None,
            context: None,
        };
        let layout = OriginalLayout::same(PROFILE);
        let hash = if let Some(view) = history.room(core.room_key(room)?) {
            core.receive_borrowed_with_history(self.source, meta, layout, &raw[..len], view)?
        } else {
            core.receive_borrowed(self.source, meta, layout, &raw[..len])?
        };
        history.advance_room(core, room, at)?;
        if core.message(room, &hash)?.phase() != MessagePhase::Applied {
            return Err(Fault::NotReady.into());
        }
        while core.pop_event().is_some() {}
        history.changed()?;
        Ok(hash)
    }

    fn join(
        &self,
        core: &mut core::Core<'id>,
        history: &mut History,
        room: Room<'id>,
        at: u64,
    ) -> Result<Hash, Error> {
        self.submit(
            core,
            history,
            room,
            Body::Join {
                epoch: &core.service_state(room)?.epoch,
                public_key: wire::PublicKey::new(&self.public).map_err(core::Error::from)?,
                hpke_key: HpkePublicKey::new(&[0; 36]).map_err(core::Error::from)?,
            },
            at,
        )
    }
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert contact custody and historical identity across native commit and restart"
)]
async fn contact_pressure_retires_only_unowned_contacts_after_commit()
-> Result<(), Box<dyn std::error::Error>> {
    const OTHER_ROOM: Hash = [7; 64];
    const VISITOR: u8 = 61;
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let limits = core::Limits {
        contacts: 2,
        messages_per_room: 32,
        sessions_per_room: 16,
        epochs_per_room: 16,
        ..core::Limits::default()
    };
    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits, PROFILE, Limits::default())?;
    if history.directory_sync == backend::DirectorySync::Unavailable {
        return Ok(());
    }
    let mut core = restored.into_core();
    core.configure_local_peer([2; 32])?;
    history.identity_changed()?;
    let room = core.room(ROOM, None)?;
    let other = core.room(OTHER_ROOM, None)?;
    history.flush(&mut core, &mut |_| {}).await?;
    let anchor = Member::attach(&mut core, room, 42, [42; 32])?;
    anchor.join(&mut core, &mut history, room, 1)?;
    let visitor = Member::attach(&mut core, room, VISITOR, [VISITOR; 32])?;
    let first = visitor.join(&mut core, &mut history, room, 2)?;
    let visitor_other = Member::attach(&mut core, other, VISITOR, [2; 32])?;
    let second = visitor_other.join(&mut core, &mut history, other, 3)?;
    let identity = core
        .message(room, &first)?
        .sender()
        .ok_or(Fault::NotFound)?;
    assert_eq!(core.message(other, &second)?.sender(), Some(identity));
    let name = b"Visitor";
    let named = visitor.submit(
        &mut core,
        &mut history,
        room,
        Body::Name {
            name: Text::new(name)?,
        },
        4,
    )?;
    visitor.submit(
        &mut core,
        &mut history,
        room,
        Body::Leave { epoch: &first },
        5,
    )?;
    history.flush(&mut core, &mut |_| {}).await?;
    assert_eq!(core.working_sessions(room)?, 1);
    assert_eq!(core.working_contacts(), 2);
    let contact = core.resolve_contact(identity)?.ok_or(Fault::NotFound)?;
    assert_eq!(core.contact_name(contact)?, Some(name.as_slice()));

    visitor_other.submit(
        &mut core,
        &mut history,
        other,
        Body::Leave { epoch: &second },
        6,
    )?;
    let poll = |_, _: &Hash, _| false;
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
        Progress::Queued { .. }
    ));
    assert_eq!(core.working_contacts(), 2);
    assert_eq!(core.contact_name(contact)?, Some(name.as_slice()));
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
        Progress::Committed { .. }
    ));
    assert_eq!(core.working_contacts(), 1);
    assert!(core.resolve_contact(identity)?.is_none());
    assert!(
        core.epoch_members(room, &first)?
            .any(|member| member == identity)
    );
    history.shutdown_with_core(Some(&mut core)).await?;
    drop(history);

    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits, PROFILE, Limits::default())?;
    let mut core = restored.into_core();
    core.configure_local_peer([2; 32])?;
    let room = core.room(ROOM, None)?;
    let historical = core
        .message(room, &first)?
        .sender()
        .ok_or(Fault::NotFound)?;
    assert_eq!(historical.observation(), identity.observation());
    assert_eq!(core.working_contacts(), 1);
    let visitor = Member::attach(&mut core, room, VISITOR, [VISITOR; 32])?;
    let rejoin = visitor.join(&mut core, &mut history, room, 7)?;
    let replacement = core
        .message(room, &rejoin)?
        .sender()
        .ok_or(Fault::NotFound)?;
    assert_eq!(
        historical.observation().index(),
        replacement.observation().index()
    );
    assert_ne!(historical, replacement);
    assert!(core.resolve_contact(historical)?.is_none());
    let contact = core.resolve_contact(replacement)?.ok_or(Fault::NotFound)?;
    assert!(core.contact_name(contact)?.is_none());
    assert!(
        core.service_local_original(visitor.source, &named, None)?
            .is_none()
    );
    history.shutdown_with_core(Some(&mut core)).await?;
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "check working custody, slot reuse and read permissions across native restart"
)]
async fn committed_membership_cuts_reuse_small_tables_and_preserve_local_reads()
-> Result<(), Box<dyn std::error::Error>> {
    const SEED: u8 = 42;
    const LATEST_ID: ShortHash = [44; 32];
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let limits = core::Limits {
        messages_per_room: 8,
        sessions_per_room: 3,
        epochs_per_room: 4,
        ..core::Limits::default()
    };
    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits, PROFILE, Limits::default())?;
    if history.directory_sync == backend::DirectorySync::Unavailable {
        return Ok(());
    }
    let mut core = restored.into_core();
    core.configure_local_peer([2; 32])?;
    history.identity_changed()?;
    let room = core.room(ROOM, None)?;
    history.flush(&mut core, &mut |_| {}).await?;
    let author = Member::attach(&mut core, room, SEED, [SEED; 32])?;
    author.join(&mut core, &mut history, room, 1)?;
    let text = Body::Text {
        text: Text::new(b"before the membership changes")?,
    };
    let original = author.submit(&mut core, &mut history, room, text, 2)?;
    author.submit(&mut core, &mut history, room, Body::Id { id: &[43; 32] }, 3)?;
    let closing = author.submit(
        &mut core,
        &mut history,
        room,
        Body::Id { id: &LATEST_ID },
        4,
    )?;

    let poll = |_, _: &Hash, _| false;
    assert_eq!(core.working_sessions(room)?, 3);
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
        Progress::Queued { .. }
    ));
    assert_eq!(core.working_sessions(room)?, 3);
    assert!(matches!(
        poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
        Progress::Committed { .. }
    ));
    assert_eq!(core.working_sessions(room)?, 1);
    assert!(core.retained_id(room, &closing)?.is_some());
    assert!(history.room(&ROOM).is_some());

    for index in 0..6 {
        let seed = 60 + index;
        let visitor = Member::attach(&mut core, room, seed, [seed; 32])?;
        let at = 5 + u64::from(index) * 2;
        let join = visitor.join(&mut core, &mut history, room, at)?;
        visitor.submit(
            &mut core,
            &mut history,
            room,
            Body::Leave { epoch: &join },
            at + 1,
        )?;
        if index == 0 {
            assert_eq!(core.working_epochs(room)?, 3);
            assert!(matches!(
                poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
                Progress::Queued { .. }
            ));
            assert_eq!(core.working_epochs(room)?, 3);
            assert!(matches!(
                poll_fn(|cx| history.poll(cx, &mut core, true, poll)).await?,
                Progress::Committed { .. }
            ));
            assert!(core.working_epochs(room)? < 3);
        }
        history.flush(&mut core, &mut |_| {}).await?;
    }
    // Membership pressure can select settled epochs while retaining other
    // originals. Exercise message pressure separately before restarting.
    let mut next_at = 17;
    for _ in 0..limits.messages_per_room {
        if location(&history, &original).is_ok() {
            break;
        }
        author.submit(&mut core, &mut history, room, text, next_at)?;
        history.flush(&mut core, &mut |_| {}).await?;
        next_at += 1;
    }
    let selected = location(&history, &original)?;
    assert!(core.retained_id(room, &original)?.is_none());
    assert!(core.working_epochs(room)? < limits.epochs_per_room);
    assert!(core.working_sessions(room)? < limits.sessions_per_room);
    history.shutdown_with_core(Some(&mut core)).await?;
    drop(history);

    let mut instance = core::Instance::new();
    let (mut history, restored) =
        History::open(&mut instance, &path, limits, PROFILE, Limits::default())?;
    let mut core = restored.into_core();
    core.configure_local_peer([2; 32])?;
    let room = core.retained_rooms().next().ok_or(Fault::NotFound)?;
    assert_eq!(location(&history, &original)?, selected);
    assert!(history.request_page(selected.page())?);
    poll_fn(|cx| history.poll_read(cx)).await?;
    let author = Member::attach(&mut core, room, SEED, LATEST_ID)?;
    assert!(core.service_member(author.source)?.is_none());
    author.submit(&mut core, &mut history, room, text, next_at)?;
    let newcomer = Member::attach(&mut core, room, 90, [90; 32])?;
    newcomer.join(&mut core, &mut history, room, next_at + 1)?;

    let mut workspace = HistoryWorkspace::growable(history.workspace_limit());
    let view = history.room(&ROOM);
    for (reader, expected) in [(author.source, Some(original)), (newcomer.source, None)] {
        let mut found = None;
        assert_eq!(
            core.visit_service_local_history(reader, &original, view, &mut workspace, |item| {
                let ServiceLocalHistoryMatch::Committed(hash) = item else {
                    return Err(Fault::Conflict.into());
                };
                assert!(found.replace(hash).is_none());
                Ok(())
            })?,
            ServiceLocalHistory::Resolved
        );
        assert_eq!(found, expected);
    }

    let view = history.original_view(selected)?.ok_or(Fault::NotFound)?;
    let reply = core
        .service_local_original(author.source, &original, Some(view))?
        .ok_or(Fault::NotFound)?;
    assert_eq!(reply.hash(), &original);
    assert!(reply.attribution().member.is_none());
    assert!(
        core.service_local_original(newcomer.source, &original, Some(view))?
            .is_none()
    );
    history.flush(&mut core, &mut |_| {}).await?;
    history.shutdown_with_core(Some(&mut core)).await?;
    Ok(())
}
