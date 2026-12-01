//! Exact member originals, recipient scope and ancestry across a page cut.

use super::*;
use gnunet_identity::SecretKey;
use gnunet_types::AbsoluteTime;
use gnunet_wire::official::RelativeTime;
use wire::{
    SensitiveBytes,
    body::{Body, Text},
    envelope::Kind,
    keys::HpkePublicKey,
    padding,
    profile::Profile,
};

mod rejections;

struct FixedEntropy;

const PROFILE: Profile = Profile::LITTLE_255;
const LAYOUT: OriginalLayout = OriginalLayout::same(PROFILE);

impl gnunet_crypto::Entropy for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Fault> {
        out.fill(9);
        Ok(())
    }
}

const fn metadata(epoch: Hash) -> ReceiveMeta {
    ReceiveMeta {
        epoch,
        flags: 0,
        requested: false,
        sender_hash: None,
        context: None,
    }
}

fn submit<'id>(
    core: &mut Core<'id>,
    (room, source): (Room<'id>, Source<'id>),
    frame: &SensitiveBuffer<1024>,
    at: u64,
) -> Result<Hash, Error> {
    let hash = core.receive_borrowed(
        source,
        metadata(core.service_state(room)?.epoch),
        LAYOUT,
        frame.expose(),
    )?;
    core.advance(room, at)?;
    while core.pop_event().is_some() {}
    Ok(hash)
}

fn signed(
    key: &SecretKey,
    sender: &ShortHash,
    previous: &Hash,
    body: Body<'_>,
    at: u64,
) -> Result<SensitiveBuffer<1024>, Error> {
    let mut frame = SensitiveBuffer::new();
    frame.encode_signed(
        key,
        crypto::signature::SigningHeader {
            timestamp: AbsoluteTime::from_micros(at),
            sender_id: sender,
            previous,
        },
        body,
        PROFILE,
        padding::Encode::Absent,
    )?;
    Ok(frame)
}

#[cfg(feature = "std")]
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert a signed REQUEST keeps its original generation's history rights"
)]
fn requests_keep_original_scope_after_the_signing_session_leaves_working_storage()
-> Result<(), Error> {
    const MAXIMUM: usize = 8192;
    let mut instance = Instance::new();
    let limits = structural_core(&mut instance)?.limits;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer(PEER)?;
    let room = core.room(ROOM, None)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    let mut seed = Zeroizing::new([81; 36]);
    seed[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::from_serialized(&seed[..])?;
    let public = key.public_key()?;
    let (original_id, successor_id) = ([11; 32], [12; 32]);
    core.bind_service_client(source, public, original_id)?;
    let address = (room, source);
    let sign = |previous: &Hash, body: Body<'_>, at| signed(&key, &original_id, previous, body, at);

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
    let join = submit(&mut core, address, &join, 1)?;
    let body = Body::Text {
        text: Text::new(b"history across an ID change")?,
    };
    let earlier = submit(&mut core, address, &sign(&join, body, 2)?, 2)?;
    let change = sign(&earlier, Body::Id { id: &successor_id }, 5)?;
    let digest = |frame: &SensitiveBuffer<1024>| -> Result<Hash, Error> {
        let message =
            wire::message::Message::decode(frame.expose(), PROFILE, padding::Decode::Absent)?;
        Ok(crypto::signature::message_hash(message))
    };
    let later_frame = signed(&key, &successor_id, &digest(&change)?, body, 6)?;
    let later = digest(&later_frame)?;
    let mut requests = [None; 2];
    for ((at, target), request) in [(3, &earlier), (4, &later)].into_iter().zip(&mut requests) {
        let frame = sign(&earlier, Body::Request { hash: target }, at)?;
        let hash = submit(&mut core, address, &frame, at)?;
        *request = core.service_request_authority(source, &hash)?;
    }
    submit(&mut core, address, &change, 5)?;
    for _ in 0..limits.messages_per_room {
        if core.advance(room, 5)? == 0 {
            break;
        }
        while core.pop_event().is_some() {}
    }
    assert_eq!(submit(&mut core, address, &later_frame, 6)?, later);
    assert!(core.service_may_read(source, &later)?);

    let mut blocked = alloc::vec![false; core.session_detachment_flags(room)?];
    let sessions: alloc::vec::Vec<_> = core.detachable_sessions(room, &mut blocked)?.collect();
    assert_eq!(sessions.len(), 1);
    let plan = core.begin_history_detachment(room, &[], &sessions)?;
    let mut page = [0; 2048];
    let mut duplicate = [0; 2048];
    let mut working = [0; MAXIMUM];
    let mut ranges = [const { ArchiveOriginalCell::EMPTY }; 6];
    let mut originals = ArchiveOriginals::new(&mut ranges);
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let page = plan.prepare_page_into(ID, &mut page, no_cold)?;
    let second = GraphPageIdentity::new(NAMESPACE, ROOM, ID.emission(), ID.ordinal() + 1);
    let duplicate = plan.prepare_page_into(second, &mut duplicate, no_cold)?;
    let working = plan.prepare_checkpoint_into(&mut working, &mut originals, no_cold)?;
    plan.settle_resident()?;
    assert_eq!(core.working_sessions(room)?, 1);

    let archive = working.expose();
    // No message cells are needed for session-only pages.
    let pages = [
        CommittedGraphPage::decode(page.expose(), ID, limits, &mut [])?,
        CommittedGraphPage::decode(duplicate.expose(), second, limits, &mut [])?,
    ];
    let mut instance = Instance::new();
    let mut input = Working(archive);
    let generation = ArchiveRead::generation(&input);
    let staged = Core::stage_archive_recovery(&mut instance, &mut input, limits, PROFILE, MAXIMUM)?;
    assert!(matches!(
        staged.accept_with_pages(generation, CommittedGraphPages::new(NAMESPACE, &pages)),
        Err(Error::Protocol(Fault::Conflict))
    ));

    let mut restored = Instance::new();
    let mut working = Working(archive);
    let generation = ArchiveRead::generation(&working);
    let (_, index) =
        Core::stage_archive_recovery(&mut restored, &mut working, limits, PROFILE, MAXIMUM)?
            .index_pages(generation, NAMESPACE)?
            .add_page(&NativePage(page.expose()), ID)?
            .accept()?;
    let history = index.room_history(&ROOM).ok_or(Fault::NotFound)?;
    let [allowed, denied] = requests.map(|request| request.ok_or(Fault::NotFound));
    let (allowed, denied) = (allowed?, denied?);
    let attribution = core
        .service_request_original(allowed, Some(history))?
        .attribution();
    assert!(attribution.member.is_none());
    assert_eq!(attribution.source, Some(source));
    assert_eq!(attribution.sender, gnunet_crypto::hash512(&public));
    let digest = gnunet_crypto::hash512(&successor_id);
    assert_eq!(
        attribution.context,
        core::array::from_fn(|i| ROOM[i] ^ digest[i])
    );

    let mut work = HistoryWorkspace::growable(limits.messages_per_room);
    let mut answer = None;
    assert!(
        core.visit_service_request_history(allowed, Some(history), &mut work, |item| {
            let ServiceHistoryItem::Resident {
                message,
                answer: selected,
                ..
            } = item
            else {
                return Err(Fault::Conflict.into());
            };
            assert_eq!(message.hash(), &earlier);
            assert!(answer.replace(selected).is_none());
            Ok(())
        })?
    );
    let answer = answer.ok_or(Fault::NotFound)?;
    let reply = core
        .read_service_request_answer(answer, Some(history))?
        .ok_or(Fault::NotFound)?;
    assert_eq!(reply.hash(), &earlier);
    assert!(
        core.visit_service_request_history(denied, Some(history), &mut work, |_| {
            Err(Fault::PermissionDenied.into())
        })?
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert signed ancestry and archive delivery scope"
)]
fn sealed_originals_and_same_signer_key_rotation_cross_a_selected_page() -> Result<(), Error> {
    const MAXIMUM: usize = 8192;
    let mut instance = Instance::new();
    let limits = structural_core(&mut instance)?.limits;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Service, limits, PROFILE)?;
    core.configure_local_peer(PEER)?;
    let room = core.room(ROOM, None)?;
    let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
    let mut seed = Zeroizing::new([81; 36]);
    seed[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::from_serialized(&seed[..])?;
    let public = key.public_key()?;
    let public_key = wire::PublicKey::new(&public)?;
    let sender = [11; 32];
    core.bind_service_client(source, public, sender)?;
    let signed = |previous: &Hash, body: Body<'_>, at| signed(&key, &sender, previous, body, at);
    let address = (room, source);

    let zero = [0; 64];
    let join = signed(
        &zero,
        Body::Join {
            epoch: &zero,
            public_key,
            hpke_key: HpkePublicKey::new(&[0; 36])?,
        },
        1,
    )?;
    let join = submit(&mut core, address, &join, 1)?;
    let old = core.service_member(source)?.ok_or(Fault::NotReady)?;
    let old_auth = Authentication {
        owner: Some(crate::graph::owner(
            core.rooms.get(room.slot)?.sessions.get(old.slot)?,
        )),
        session: Some(old.slot),
        public,
        peer: None,
    };
    let mut hpke = [0; 36];
    hpke[4..].copy_from_slice(
        crypto::EcdheSecret::from_bytes([27; 32])
            .public_key()
            .as_bytes(),
    );
    let transition = signed(
        &join,
        Body::Key {
            public_key,
            hpke_key: HpkePublicKey::new(&hpke)?,
        },
        2,
    )?;
    let transition = submit(&mut core, address, &transition, 2)?;
    let current = core.service_member(source)?.ok_or(Fault::NotReady)?;
    assert_ne!(old, current);
    let group_frame = signed(
        &transition,
        Body::Group {
            identifier: &[41; 32],
            initiator: &[42; 64],
            partner: &[43; 64],
            timeout: RelativeTime::from_micros(100),
        },
        3,
    )?;
    let group = submit(&mut core, address, &group_frame, 3)?;
    let text = Body::Text {
        text: Text::new(b"sealed across the archive cut")?,
    };
    let mut sealed = SensitiveBuffer::<1024>::new();
    sealed.seal_secret(
        &[51; 32],
        &crypto::AeadKey::from_bytes([52; 32]),
        text,
        PROFILE,
        &mut SensitiveBuffer::<512>::new(),
        &mut FixedEntropy,
    )?;
    let secret_frame = signed(
        &group,
        Body::decode(Kind::SECRET, sealed.expose(), PROFILE)?,
        4,
    )?;
    let secret = submit(&mut core, address, &secret_frame, 4)?;
    let later = signed(&secret, text, 5)?;
    let later = submit(&mut core, address, &later, 5)?;

    let mut hashes = [group, secret];
    hashes.sort_unstable();
    let plan = core.begin_graph_detachment(room, &hashes)?;
    let mut page_bytes = [0; 4096];
    let mut working_bytes = [0; MAXIMUM];
    let mut ranges = [const { ArchiveOriginalCell::EMPTY }; 3];
    let mut originals = ArchiveOriginals::new(&mut ranges);
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let page = plan.prepare_page_into(ID, &mut page_bytes, no_cold)?;
    let working = plan.prepare_checkpoint_into(&mut working_bytes, &mut originals, no_cold)?;
    plan.settle(&originals)?;
    let native = NativePage(page.expose());
    let mut cells = [ArchiveHistoryCell::EMPTY; 2];
    let page = CommittedGraphPage::open(&native, ID, limits, &mut cells)?;
    let mut recovered = Instance::new();
    let mut working = Working(working.expose());
    let generation = ArchiveRead::generation(&working);
    let (_, index) =
        Core::stage_archive_recovery(&mut recovered, &mut working, limits, PROFILE, MAXIMUM)?
            .index_pages(generation, NAMESPACE)?
            .add_page(&native, ID)?
            .accept()?;
    let view = index.room_history(&ROOM).ok_or(Fault::NotFound)?;
    let group_view = view.with_indexed_page(
        view.detached_original_location(&group)
            .ok_or(Fault::NotFound)?,
        page,
    )?;
    let replay = core
        .service_detached_app_bootstrap_original(source, &group, group_view)?
        .ok_or(Fault::NotFound)?;
    assert!(replay.is_sender());
    assert_eq!(replay.bytes(), group_frame.expose());
    assert!(
        core.service_detached_peer_bootstrap_original(room, &group, group_view)?
            .is_none()
    );
    let secret_view = view.with_indexed_page(
        view.detached_original_location(&secret)
            .ok_or(Fault::NotFound)?,
        page,
    )?;
    assert_eq!(
        core.service_detached_get_original(source, source, &secret, secret_view)?
            .ok_or(Fault::NotFound)?
            .bytes(),
        secret_frame.expose()
    );

    hpke[4..].copy_from_slice(
        crypto::EcdheSecret::from_bytes([28; 32])
            .public_key()
            .as_bytes(),
    );
    let later_key = signed(
        &later,
        Body::Key {
            public_key,
            hpke_key: HpkePublicKey::new(&hpke)?,
        },
        6,
    )?;
    let accepted = core.receive_borrowed_with_history(
        source,
        metadata(join),
        LAYOUT,
        later_key.expose(),
        view,
    )?;
    let row = core.rooms.get_mut(room.slot)?;
    let node = row.find_node(&accepted).ok_or(Fault::NotFound)?;
    // This represents the same verified signature cached before the prior KEY took effect.
    row.history.get_mut(node)?.auth = Some(old_auth);
    core.advance_with_committed_history(room, 6, view)?;
    let member = core.service_member(source)?.ok_or(Fault::NotReady)?;
    let row = core.rooms.get(room.slot)?;
    assert_eq!(row.sessions.get(member.slot)?.hpke, hpke);
    assert!(
        row.history
            .get(node)?
            .auth
            .is_some_and(|auth| auth.session == Some(current.slot))
    );
    assert!(
        !core
            .service_detached_app_bootstrap_original(source, &group, group_view)?
            .ok_or(Fault::NotFound)?
            .is_sender()
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert retired graph anchors across an actual detachment and recovery"
)]
fn retired_discourse_releases_slots_without_losing_ancestry_or_deduplication() -> Result<(), Error>
{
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
    let mut seed = Zeroizing::new([83; 36]);
    seed[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::from_serialized(&seed[..])?;
    let public = key.public_key()?;
    let sender = [12; 32];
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
    let discourse = [15; 32];
    let subscription = sign(
        &epoch,
        Body::Subscription {
            discourse: &discourse,
            time: RelativeTime::from_micros(20),
            flags: 0,
        },
        2,
    )?;
    let sub = submit(&mut core, address, &subscription, 2)?;
    let content = b"transient signed discourse original";
    let talk_frame = sign(
        &sub,
        Body::Talk {
            discourse: &discourse,
            data: SensitiveBytes::new(content),
        },
        3,
    )?;
    let talk = submit(&mut core, address, &talk_frame, 3)?;
    assert_eq!(core.working_messages(room)?, 3);
    assert_eq!(core.detachable_messages(room)?.count(), 0);

    core.advance(room, 100)?;
    let mut hashes = [sub, talk];
    hashes.sort_unstable();
    let plan = core.begin_graph_detachment(room, &hashes)?;
    let mut page_bytes = [0; 4096];
    let mut working_bytes = [0; MAXIMUM];
    let mut cells = [const { ArchiveOriginalCell::EMPTY }; 1];
    let mut originals = ArchiveOriginals::new(&mut cells);
    let no_cold = |_, _: &mut [u8]| Err(Fault::Conflict.into());
    let page = plan.prepare_page_into(ID, &mut page_bytes, no_cold)?;
    let working = plan.prepare_checkpoint_into(&mut working_bytes, &mut originals, no_cold)?;
    assert!(!page.expose().windows(content.len()).any(|v| v == content));
    plan.settle(&originals)?;
    assert_eq!(core.working_messages(room)?, 1);

    let mut next = Instance::new();
    let mut working = Working(working.expose());
    let generation = ArchiveRead::generation(&working);
    let (recovered, index) =
        Core::stage_archive_recovery(&mut next, &mut working, limits, PROFILE, MAXIMUM)?
            .index_pages(generation, NAMESPACE)?
            .add_page(&NativePage(page.expose()), ID)?
            .accept()?;
    let view = index.room_history(&ROOM).ok_or(Fault::NotFound)?;
    for (hash, sequence) in [(sub, 2), (talk, 3)] {
        assert_eq!(
            view.sequence_for(&hash)?.map(|at| at.get().get()),
            Some(sequence)
        );
        assert!(view.detached_original_location(&hash).is_none());
    }
    let mut walked = [HistoryCell::EMPTY; 2];
    assert!(view.is_ancestor(&sub, &talk, &mut HistoryWorkspace::from_cells(&mut walked)?)?);

    let later = sign(
        &talk,
        Body::Text {
            text: Text::new(b"late child of retired discourse")?,
        },
        101,
    )?;
    let child = core.receive_borrowed_with_history(
        source,
        metadata([0; 64]),
        LAYOUT,
        later.expose(),
        view,
    )?;
    core.advance_with_committed_history(room, 101, view)?;
    assert_eq!(core.message(room, &child)?.phase(), MessagePhase::Applied);
    assert_eq!(core.service_message_epoch(room, &child)?, epoch);
    let work = core.rooms.get(room.slot)?;
    assert!(work.alias(&sub).is_none() && work.alias(&talk).is_none());

    let deletion = sign(
        &child,
        Body::Deletion {
            hash: &talk,
            delay: RelativeTime::from_micros(0),
        },
        102,
    )?;
    let deleted = core.receive_borrowed_with_history(
        source,
        metadata(epoch),
        LAYOUT,
        deletion.expose(),
        view,
    )?;
    core.advance_with_committed_history(room, 102, view)?;
    assert_eq!(core.message(room, &deleted)?.phase(), MessagePhase::Applied);

    let mut restored = recovered.into_parts().0;
    restored.configure_local_peer(PEER)?;
    let room = restored.retained_rooms().next().ok_or(Fault::NotFound)?;
    let source =
        restored.attach_source(room, SourceRole::Peer(PEER), padding::Decode::Absent, None)?;
    assert_eq!(
        restored.receive_borrowed_with_history(
            source,
            metadata(epoch),
            LAYOUT,
            talk_frame.expose(),
            view,
        )?,
        talk,
    );
    assert_eq!(restored.working_messages(room)?, 1);
    assert!(!restored.has_work(room)?);
    Ok(())
}
