use super::*;
use crate::test_support::Directory;
use gnunet_crypto::EddsaPrivateKey;
use gnunet_snapshot_host::backend::{SnapshotCut, Store};
use std::fs;
use zeroize::Zeroizing;

mod cuts;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check the selected archive facts and the resident successor after reopening"
)]
fn selected_root_reopens_without_loading_page_originals_into_the_working_room()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::core::{
        OriginalLayout, ReceiveMeta, SourceRole,
        archive::GraphPageIdentity,
        crypto::signature::{SigningHeader, encode_signed_peer},
        wire::{SensitiveBytes, body::Body, padding, profile::Profile},
    };
    use gnunet_types::AbsoluteTime;
    use std::num::NonZeroU64;

    const ROOM: [u8; 64] = [29; 64];
    const PROFILE: Profile = Profile::NATIVE_255;
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let (mut store, loaded) = Store::open_selected_decoded(
        Namespace::Messenger,
        &path,
        backend::Limits::default(),
        super::recovery::OBJECT_LIMITS,
        |_| Ok::<_, backend::Failure>(()),
    )?;
    if loaded.directory_sync() == backend::DirectorySync::Unavailable {
        return Ok(());
    }

    let key = EddsaPrivateKey::from_seed([27; 32]);
    let peer = *key.public_key().as_bytes();
    let mut instance = core::Instance::new();
    let limits = core::Limits::default();
    let mut state = core::Core::new(&mut instance, core::Mode::Service, limits, PROFILE)?;
    state.configure_local_peer([2; 32])?;
    let room = state.room(ROOM, None)?;
    let source =
        state.attach_source(room, SourceRole::Peer(peer), padding::Decode::Absent, None)?;
    let mut previous = [0; 64];
    let mut hashes = [[0; 64]; 2];
    for (row, (hash, body)) in hashes
        .iter_mut()
        .zip([
            Body::Peer { peer: &peer },
            Body::Connection {
                amount: 1,
                flags: 0,
            },
        ])
        .enumerate()
    {
        let now = row as u64 + 1;
        let mut raw_body = [0; 64];
        let len = body.encode(PROFILE, &mut raw_body)?;
        let mut original = Zeroizing::new([0; 512]);
        let length = encode_signed_peer(
            &key,
            SigningHeader {
                timestamp: AbsoluteTime::from_micros(now),
                sender_id: &peer,
                previous: &previous,
            },
            body.kind(),
            SensitiveBytes::new(&raw_body[..len]),
            PROFILE,
            padding::Encode::Absent,
            &mut original[..],
        )?;
        *hash = state.receive_borrowed(
            source,
            ReceiveMeta {
                epoch: [0; 64],
                flags: 4,
                requested: false,
                sender_hash: None,
                context: None,
            },
            OriginalLayout::same(PROFILE),
            &original[..length],
        )?;
        state.advance(room, now)?;
        while state.pop_event().is_some() {}
        previous = *hash;
    }

    let [detached, frontier] = hashes;
    let selected = [detached];
    let identity =
        GraphPageIdentity::new(super::recovery::PAGE_NAMESPACE, ROOM, NonZeroU64::MIN, 0);
    let mut page = Zeroizing::new(vec![0; 4096]);
    let mut plan = state.begin_graph_detachment(room, &selected)?;
    let used = plan
        .prepare_page_into(identity, &mut page, |_, _| Err(Fault::Conflict.into()))?
        .into_len_for_storage();
    page.truncate(used);
    let working = plan.prepare_streamed_checkpoint(Limits::default().image_bytes)?;
    let body = backend::Body::encoded(working.len(), move |writer| {
        working.write_chunks(|chunk| writer.write_all(chunk))
    });
    assert_eq!(
        store
            .commit_cut(0, SnapshotCut::append_object(body, page))?
            .generation(),
        1
    );
    plan.settle_resident()?;
    assert!(state.message(room, &frontier)?.original().is_some());
    assert!(state.retained_id(room, &detached)?.is_none());
    drop((state, store));

    let mut fresh = core::Instance::new();
    let (history, restored) = History::open(&mut fresh, &path, limits, PROFILE, Limits::default())?;
    let archive = history.room(&ROOM).ok_or(Fault::NotFound)?;
    let original = archive
        .detached_original_location(&detached)
        .ok_or(Fault::NotFound)?;
    assert_eq!(original.page(), identity);
    assert_eq!(original.sequence(), NonZeroU64::MIN);
    history.check_restored(&restored)?;
    let state = restored.into_core();
    let room = state.retained_rooms().next().ok_or(Fault::NotFound)?;
    assert!(state.message(room, &frontier)?.original().is_some());
    assert!(state.retained_id(room, &detached)?.is_none());
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check committed generation and authenticated original recovery"
)]
fn streamed_checkpoint_checks_envelope_and_retained_signature()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_messenger_core::wire::{SensitiveBytes, body::Body, padding, profile::Profile};
    use gnunet_types::AbsoluteTime;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let directory = Directory::new()?;
            let path = directory.0.join("history");
            let key = EddsaPrivateKey::from_seed([17; 32]);
            let peer = *key.public_key().as_bytes();
            let profile = Profile::NATIVE_255;
            let mut instance = core::Instance::new();
            let (mut history, restored) = History::open(
                &mut instance,
                &path,
                core::Limits::default(),
                profile,
                Limits::default(),
            )?;
            let mut state = restored.into_core();
            let room_key = [42; 64];
            state.configure_local_peer(peer)?;
            history.identity_changed()?;
            let room = state.room(room_key, None)?;
            let source = state.attach_source(
                room,
                core::SourceRole::ServiceSigner(peer),
                padding::Decode::Absent,
                None,
            )?;
            state.prepare_peer(source, peer, Body::Peer { peer: &peer }, 10, 100)?;
            let mut draft = [0; 32];
            let slot = core::ByteSlot::new(&mut draft);
            let work = state
                .take_service_signing_work_into(room, &slot)?
                .ok_or(Fault::NotReady)?;
            let mut raw = Zeroizing::new([0; 512]);
            let used = core::crypto::signature::encode_signed_peer(
                &key,
                core::crypto::signature::SigningHeader {
                    timestamp: AbsoluteTime::from_micros(work.timestamp),
                    sender_id: &work.sender,
                    previous: &work.previous,
                },
                work.kind,
                SensitiveBytes::new(work.body.expose()),
                profile,
                padding::Encode::Absent,
                &mut raw[..],
            )?;
            let binding = work.binding;
            drop(work);
            state.complete_signature_from(binding, &raw[..used], padding::Decode::Absent, 11)?;
            let hash = state.service_commit_signature(binding, 11)?;
            state.retire_operation(binding.operation())?;
            while state.pop_event().is_some() {}
            assert!(state.advance(room, 11)? > 0);
            let charged = state.charged_bytes();
            history.flush(&mut state, &mut |_| {}).await?;
            let generation = history.generation();
            assert!(state.charged_bytes() > charged);
            assert_eq!(history.shutdown().await?.generation, generation);
            drop(history);
            drop(state);

            let mut fresh = core::Instance::new();
            let (mut history, restored) = History::open(
                &mut fresh,
                &path,
                core::Limits::default(),
                profile,
                Limits::default(),
            )?;
            let state = restored.into_core();
            let room = state.retained_rooms().next().ok_or(Fault::NotFound)?;
            assert_eq!(state.room_key(room)?, &room_key);
            assert_eq!(state.message(room, &hash)?.original(), Some(&raw[..used]));
            assert_eq!(history.shutdown().await?.generation, generation);
            drop((history, state));

            // Change only the signature and commit a valid storage envelope.
            // Storage integrity cannot substitute for the original signature.
            let (mut store, loaded) = Store::open_selected_decoded(
                Namespace::Messenger,
                &path,
                backend::Limits::default(),
                super::recovery::OBJECT_LIMITS,
                |body| -> Result<_, backend::Failure> {
                    let mut bytes = Zeroizing::new(vec![0; body.remaining()]);
                    body.read_exact(&mut bytes)?;
                    Ok(bytes)
                },
            )?;
            let mut body = loaded.into_body().ok_or(Fault::NotFound)?;
            let start = body.windows(used).position(|value| value == &raw[..used]).ok_or(Fault::NotFound)?;
            body[start + core::wire::envelope::SIGNATURE_LEN - 1] ^= 1;
            let body_len = body.len();
            store.commit(generation, body)?;
            drop(store);
            let mut rejected = core::Instance::new();
            assert!(matches!(
                History::open(&mut rejected, &path, core::Limits::default(), profile, Limits::default()),
                Err(Error::Core(core::Error::Crypto(_)))
            ));

            // An invalid outer checksum takes precedence over an inner decoder
            // error, even when the decoder stops at the damaged leading byte.
            let image = path.join("messenger.snapshot");
            let mut bytes = Zeroizing::new(fs::read(&image)?);
            let start = bytes.len().checked_sub(body_len).ok_or(Fault::Storage)?;
            bytes[start] ^= 1;
            fs::write(image, &*bytes)?;
            assert!(matches!(
                History::open(&mut rejected, &path, core::Limits::default(), profile, Limits::default()),
                Err(Error::Store(error)) if error.stage == "image-checksum"
            ));
            Ok(())
        })
}

// Actual owned storage/worker receipts. There is no simulated network or
// claim that these test-owned keys establish a live PILS source.
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Compare committed identity cuts and historical-only restoration using the actual worker"
)]
fn identity_cuts_reopen_as_history_and_fresh_authority_requires_a_new_commit()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let directory = Directory::new()?;
            let path = directory.0.join("history");
            let peers = [31, 32, 33].map(|seed| {
                *EddsaPrivateKey::from_seed([seed; 32])
                    .public_key()
                    .as_bytes()
            });
            let profile = core::wire::profile::Profile::NATIVE_255;
            let mut instance = core::Instance::new();
            let (mut history, restored) = History::open(
                &mut instance,
                &path,
                core::Limits::default(),
                profile,
                Limits::default(),
            )?;
            let mut state = restored.into_core();
            let result = async {
                state.configure_local_peer(peers[0])?;
                history.identity_changed()?;
                assert!(!history.ready());
                history.flush(&mut state, &mut |_| {}).await?;
                assert_eq!(history.historical_peer(), Some(peers[0]));
                assert!(state.rotate_local_peer(peers[1])?);
                history.identity_changed()?;
                assert!(!history.ready());
                assert_eq!(history.historical_peer(), Some(peers[0]));
                history.flush(&mut state, &mut |_| {}).await?;
                assert_eq!(history.historical_peer(), Some(peers[1]));
                Ok::<_, Error>(())
            }
            .await;
            let stopped = history.shutdown().await;
            result?;
            stopped?;
            drop(history);
            drop(state);

            let mut fresh = core::Instance::new();
            let (mut history, restored) = History::open(
                &mut fresh,
                &path,
                core::Limits::default(),
                profile,
                Limits::default(),
            )?;
            let mut state = restored.into_core();
            let result = async {
                assert!(history.ready());
                assert_eq!(history.historical_peer(), Some(peers[1]));
                assert!(state.is_own_signer(&peers[0]) && state.is_own_signer(&peers[1]));
                assert!(matches!(
                    state.prepare_archive(65535),
                    Err(core::Error::Protocol(Fault::NotReady))
                ));
                // A newly authorized current source can adopt owned historical
                // data without claiming a common master with its past authors.
                state.configure_local_peer(peers[2])?;
                history.identity_changed()?;
                assert!(!history.ready());
                assert_eq!(history.historical_peer(), Some(peers[1]));
                history.flush(&mut state, &mut |_| {}).await?;
                assert!(history.ready());
                assert_eq!(history.historical_peer(), Some(peers[2]));
                assert!(state.is_own_signer(&peers[0]) && state.is_own_signer(&peers[1]));
                Ok::<_, Error>(())
            }
            .await;
            let stopped = history.shutdown().await;
            result?;
            stopped?;
            Ok(())
        })
}
