//! Native private filesystem transactions; bodies contain only public test bytes.
use super::*;
use std::{ffi::OsStr, fs, io, path::PathBuf};
type Result = std::result::Result<(), Box<dyn std::error::Error>>;

#[path = "tests/selection.rs"]
mod selection;

#[cfg(unix)]
mod continuity;

#[test]
#[cfg(unix)]
fn replay_namespace_refuses_a_nonprivate_parent_before_creating_any_entry() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Private::create()?;
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755))?;
    assert!(
        Store::open(
            Namespace::TransportTcp,
            scratch.0.join("replay"),
            Limits::default()
        )
        .is_err()
    );
    assert_eq!(Directory::open(&scratch.0)?.entries()?.count(), 0);
    Ok(())
}

struct Private(PathBuf);
impl Private {
    fn create() -> io::Result<Self> {
        let mut nonce = [0; 16];
        gnunet_native::entropy::fill(&mut nonce)?;
        let parent = std::env::temp_dir();
        let name = format!("gnunet-snapshot-test-{:032x}", u128::from_be_bytes(nonce));
        Directory::open(&parent)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }
}
impl Drop for Private {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_namespace_roundtrips_its_existing_envelope_and_actual_barrier_profile() -> Result {
    let scratch = Private::create()?;
    for (index, namespace) in [
        Namespace::Identity,
        Namespace::Namestore,
        Namespace::Revocation,
        Namespace::Oidc,
        Namespace::Hostlist,
        Namespace::Transport,
        Namespace::TransportDv,
        Namespace::TransportTcp,
        Namespace::GnsPublication,
        Namespace::GnsResolutionExpiry,
    ]
    .into_iter()
    .enumerate()
    {
        let path = scratch.0.join(index.to_string());
        let (mut store, loaded) = Store::open(namespace, &path, Limits::default())?;
        assert!(loaded.created_directory());
        assert_eq!(loaded.generation(), 0);
        assert_eq!(loaded.namespace(), namespace);
        let root_barrier = Directory::open(&path)?.sync()?;
        let parent_barrier = Directory::open(&scratch.0)?.sync()?;
        assert_eq!(
            loaded.directory_sync(),
            root_barrier.combine(parent_barrier)
        );
        assert!(loaded.into_body().is_empty());
        let first = store.commit(0, Zeroizing::new(b"public first body".to_vec()))?;
        assert_eq!(first.namespace(), namespace);
        assert_eq!(first.generation(), 1);
        assert_eq!(first.directory_sync(), root_barrier);
        store.commit(1, Zeroizing::new(b"public replacement".to_vec()))?;
        let bytes = fs::read(path.join(namespace.image()))?;
        assert_eq!(&bytes[..8], namespace.magic());
        assert_eq!(&bytes[8..16], &2u64.to_be_bytes());
        assert_eq!(&bytes[HEADER..], b"public replacement");
        drop(store);
        let (reopened, loaded) = Store::open(namespace, &path, Limits::default())?;
        assert!(!loaded.created_directory());
        assert_eq!(loaded.generation(), 2);
        assert_eq!(loaded.into_body().as_slice(), b"public replacement");
        assert_eq!(reopened.generation(), 2);
    }
    Ok(())
}

#[test]
fn durable_open_prepares_managed_parents_and_refuses_a_missing_direct_parent() -> Result {
    let scratch = Private::create()?;
    let namespace = Namespace::GnsResolutionExpiry;
    let path = scratch.0.join("data/gns/expiry");
    let limits = Limits::default();
    assert!(matches!(
        Store::open_durable(namespace, &path, limits),
        Err(error) if error.stage == "open-parent"
    ));
    assert!(!scratch.0.join("data").exists());
    let (mut store, initial) = Store::open_durable_under(namespace, &scratch.0, &path, limits)?;
    assert!(initial.created_directory());
    assert_eq!(initial.directory_sync(), DirectorySync::Synchronized);
    let receipt = store.commit(0, Zeroizing::new(b"retained".to_vec()))?;
    assert_eq!(receipt.directory_sync(), DirectorySync::Synchronized);
    drop(store);
    let (_, reopened) = Store::open_durable_under(namespace, &scratch.0, &path, limits)?;
    assert!(!reopened.created_directory());
    assert_eq!(reopened.directory_sync(), DirectorySync::Synchronized);
    assert_eq!(reopened.into_body().as_slice(), b"retained");
    Ok(())
}

#[test]
fn managed_open_checks_the_entire_relative_path_before_creating_anything() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("new/../elsewhere/expiry");
    assert!(matches!(
        Store::open_durable_under(Namespace::GnsResolutionExpiry, &scratch.0, &path, Limits::default()),
        Err(error) if error.reason == Error::InvalidInput
    ));
    assert_eq!(Directory::open(&scratch.0)?.entries()?.count(), 0);
    Ok(())
}

#[test]
#[cfg(unix)]
fn managed_open_refuses_an_intermediate_symlink() -> Result {
    let scratch = Private::create()?;
    let outside = Private::create()?;
    std::os::unix::fs::symlink(&outside.0, scratch.0.join("redirected"))?;
    let path = scratch.0.join("redirected/gns/expiry");
    assert!(matches!(
        Store::open_durable_under(Namespace::GnsResolutionExpiry, &scratch.0, &path, Limits::default()),
        Err(error) if error.stage == "managed-parent-open"
    ));
    assert_eq!(Directory::open(&outside.0)?.entries()?.count(), 0);
    Ok(())
}

#[test]
fn loss_of_a_required_barrier_does_not_acknowledge_the_replacement() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("expiry");
    let namespace = Namespace::GnsResolutionExpiry;
    let limits = Limits::default();
    let (mut store, _) = Store::open_durable(namespace, &path, limits)?;
    let receipt = store.commit_image_with_sync(
        0,
        Body::from(Zeroizing::new(b"replacement".to_vec())),
        DirectoryBarrier::Observe,
        |directory, target, file| {
            gnunet_native::filesystem::publication::synchronize_published(directory, target, file)
                .map(|_| DirectorySync::Unavailable)
        },
    );
    let Err(lost) = receipt else {
        return Err("an unavailable barrier acknowledged the replacement".into());
    };
    assert_eq!(lost.exposure, Exposure::Unknown);
    assert_eq!(lost.reason, Error::OutcomeUnknown);
    assert_eq!(store.generation(), 0);
    assert!(matches!(
        store.commit(0, Zeroizing::new(b"retry".to_vec())),
        Err(error) if Arc::ptr_eq(&error, &lost)
    ));
    drop(store);
    let (_, loaded) = Store::open_durable(namespace, &path, limits)?;
    assert_eq!(loaded.generation(), 1);
    assert_eq!(loaded.into_body().as_slice(), b"replacement");
    Ok(())
}

#[test]
fn snapshot_readback_uses_the_original_readonly_file_across_chunks() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("replay");
    let namespace = Namespace::TransportTcp;
    let limits = Limits::default();
    let (mut store, _) = Store::open(namespace, &path, limits)?;
    let mut body = Zeroizing::new(vec![42; 16_385]);
    body[8192] = 17;
    store.commit(0, body.clone())?;
    let committed = store.image.as_ref().ok_or("missing committed file")?;
    gnunet_native::filesystem::validate_readonly(&committed.file)?;
    let identity = committed.identity;
    drop(store);

    let (mut reopened, loaded) = Store::open(namespace, &path, limits)?;
    assert_eq!(loaded.into_body().as_slice(), body.as_slice());
    let original = reopened.image.as_mut().ok_or("missing original file")?;
    assert_eq!(original.identity, identity);
    gnunet_native::filesystem::validate_readonly(&original.file)?;
    use std::io::{Read, Seek, SeekFrom};
    original.file.seek(SeekFrom::Start(0))?;
    let mut header = [0; HEADER];
    original.file.read_exact(&mut header)?;
    body[16_384] ^= 1;
    assert!(
        matches!(image::verify(&reopened.dir, OsStr::new(namespace.image()), &mut original.file, &header, body.len(), |out| out.write_all(&body)),
        Err(error) if error.stage == "readback-mismatch")
    );
    Ok(())
}

#[test]
fn streamed_recovery_preserves_original_bytes_and_receipt() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("streamed");
    let namespace = Namespace::Namestore;
    let limits = Limits::default();
    let (mut store, initial) = Store::open_decoded(namespace, &path, limits, |_| {
        Err::<(), _>(failure("unexpected-decoder", Error::InvalidInput, None))
    })?;
    assert!(initial.created_directory());
    assert!(initial.into_body().is_none());

    let bytes: Vec<_> = (0u8..=250).cycle().take(32_777).collect();
    store.commit(0, Zeroizing::new(bytes.clone()))?;
    let identity = store
        .image
        .as_ref()
        .ok_or("missing committed file")?
        .identity;
    drop(store);
    let (store, loaded) = Store::open_decoded(namespace, &path, limits, |body| {
        assert_eq!(body.generation().get(), 1);
        let mut decoded = vec![0; body.remaining()];
        let (direct, rest) = decoded.split_at_mut(12_300);
        body.read_exact(direct)?;
        body.read_exact(&mut rest[..19])?;
        body.read_exact(&mut rest[19..])?;
        assert_eq!(body.remaining(), 0);
        Ok::<_, Failure>(decoded)
    })?;
    let original = store.image.as_ref().ok_or("missing recovered file")?;
    gnunet_native::filesystem::validate_readonly(&original.file)?;
    assert_eq!(original.identity, identity);
    assert_eq!(loaded.generation(), 1);
    assert_eq!(loaded.namespace(), namespace);
    assert_eq!(loaded.into_body(), Some(bytes));
    Ok(())
}

#[test]
fn streamed_recovery_checks_unread_bytes_before_returning_decoder_error() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("streamed");
    let namespace = Namespace::Namestore;
    let limits = Limits::default();
    let (mut store, _) = Store::open(namespace, &path, limits)?;
    store.commit(0, Zeroizing::new(vec![15; 19_000]))?;
    drop(store);
    let refuse = |_: &mut RecoveryBody<'_>| {
        Err::<(), _>(failure("decode-fixture", Error::InvalidInput, None))
    };
    let image = path.join(namespace.image());
    assert!(
        matches!(Store::open_decoded(namespace, &path, limits, refuse),
        Err(error) if error.stage == "decode-fixture")
    );
    let mut bytes = fs::read(&image)?;
    *bytes.last_mut().ok_or("missing body")? ^= 1;
    fs::write(&image, &bytes)?;
    assert!(matches!(Store::open(namespace, &path, limits),
        Err(error) if error.stage == "image-checksum"));
    assert!(
        matches!(Store::open_decoded(namespace, &path, limits, refuse),
        Err(error) if error.stage == "image-checksum")
    );
    assert!(
        matches!(Store::open_decoded(namespace, &path, limits, |_| Ok::<_, Failure>(())),
        Err(error) if error.stage == "image-checksum")
    );
    fs::write(&image, &bytes[..bytes.len() - 1])?;
    assert!(
        matches!(Store::open_decoded(namespace, &path, limits, refuse),
        Err(error) if error.stage == "image-format")
    );
    Ok(())
}

#[test]
fn encoded_body_matches_the_contiguous_image_and_recovers() -> Result {
    let scratch = Private::create()?;
    let namespace = Namespace::Namestore;
    let limits = Limits::default();
    for len in [24_593, 200_003] {
        let contiguous = scratch.0.join(format!("contiguous-{len}"));
        let encoded = scratch.0.join(format!("encoded-{len}"));
        let bytes: Vec<_> = (0u8..=250).cycle().take(len).collect();
        let (mut store, _) = Store::open(namespace, &contiguous, limits)?;
        store.commit(0, Zeroizing::new(bytes.clone()))?;
        drop(store);

        let (mut store, _) = Store::open(namespace, &encoded, limits)?;
        let expected = bytes.clone();
        let body = Body::encoded(len, move |out| {
            let (prefix, rest) = expected.split_at(len / 3 + 1);
            for chunk in prefix.chunks(73) {
                out.write_all(chunk)?;
            }
            out.flush()?;
            out.write_all(&rest[..17])?;
            out.write_all(&rest[17..])
        });
        assert_eq!(store.commit(0, body)?.generation(), 1);
        drop(store);

        assert_eq!(
            fs::read(encoded.join(namespace.image()))?,
            fs::read(contiguous.join(namespace.image()))?
        );
        let (_, loaded) = Store::open(namespace, &encoded, limits)?;
        assert_eq!(loaded.generation(), 1);
        assert_eq!(loaded.into_body().as_slice(), bytes);
    }
    Ok(())
}

#[test]
fn encoded_length_mismatch_cannot_replace_the_previous_generation() -> Result {
    let scratch = Private::create()?;
    let namespace = Namespace::Namestore;
    let limits = Limits::default();
    for (declared, kind) in [
        (2, io::ErrorKind::UnexpectedEof),
        (0, io::ErrorKind::InvalidInput),
    ] {
        let path = scratch.0.join(declared.to_string());
        let (mut store, _) = Store::open(namespace, &path, limits)?;
        store.commit(0, Zeroizing::new(b"previous".to_vec()))?;
        let error = store
            .commit(1, Body::encoded(declared, |out| out.write_all(b"x")))
            .err()
            .ok_or("invalid body was accepted")?;
        assert_eq!(error.exposure, Exposure::NotPublished);
        assert_eq!(error.io.as_ref().map(io::Error::kind), Some(kind));
        assert!(error.cleanup.is_none());
        assert_eq!(store.generation(), 1);
        drop(store);

        let (_, loaded) = Store::open(namespace, &path, limits)?;
        assert_eq!(loaded.generation(), 1);
        assert_eq!(loaded.recovered_temporaries(), 0);
        assert_eq!(loaded.into_body().as_slice(), b"previous");
    }
    Ok(())
}

#[test]
fn encoded_readback_disagreement_keeps_the_first_unknown_outcome() -> Result {
    use std::sync::atomic::{AtomicU8, Ordering};

    let scratch = Private::create()?;
    let path = scratch.0.join("encoded");
    let namespace = Namespace::Namestore;
    let limits = Limits::default();
    let (mut store, _) = Store::open(namespace, &path, limits)?;
    store.commit(0, Zeroizing::new(b"previous".to_vec()))?;
    // A deliberately nonrepeatable encoder makes the exact readback disagree.
    let byte = AtomicU8::new(42);
    let body = Body::encoded(1, move |out| {
        out.write_all(&[byte.fetch_add(1, Ordering::Relaxed)])
    });
    let failed = store
        .commit(1, body)
        .err()
        .ok_or("disagreeing readback was accepted")?;
    assert_eq!(failed.exposure, Exposure::Unknown);
    assert_eq!(failed.stage, "readback-mismatch");
    assert_eq!(store.generation(), 1);
    let again = store
        .commit(1, Zeroizing::new(b"must not publish".to_vec()))
        .err()
        .ok_or("fenced store admitted another commit")?;
    assert!(Arc::ptr_eq(&failed, &again));
    drop(store);

    let (_, loaded) = Store::open(namespace, &path, limits)?;
    assert_eq!(loaded.generation(), 2);
    assert_eq!(loaded.into_body().as_slice(), [42]);
    Ok(())
}

#[test]
fn complete_marker_never_grants_a_second_writer_the_creators_authority() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("identity");
    let (store, loaded) = Store::open(Namespace::Identity, &path, Limits::default())?;
    assert!(loaded.created_directory());
    gnunet_native::filesystem::validate_readonly(&store.marker.file)?;
    match Store::open(Namespace::Identity, &path, Limits::default()) {
        Err(error) => assert_eq!(error.reason, Error::Conflict),
        Ok(_) => return Err("second writer admitted while original lease is held".into()),
    }
    drop(store);
    let (reopened, loaded) = Store::open(Namespace::Identity, &path, Limits::default())?;
    assert!(!loaded.created_directory());
    gnunet_native::filesystem::validate_readonly(&reopened.marker.file)?;
    Ok(())
}

#[test]
fn concurrent_complete_directory_initialization_admits_one_original_writer() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("concurrent");
    let start = Arc::new(std::sync::Barrier::new(8));
    let attempts = std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 0..8 {
            let start = start.clone();
            let path = &path;
            threads.push(scope.spawn(move || {
                start.wait();
                Store::open(Namespace::TransportTcp, path, Limits::default())
            }));
        }
        threads
            .into_iter()
            .map(|thread| thread.join())
            .collect::<Vec<_>>()
    });
    let mut winner = None;
    for result in attempts {
        match result.map_err(|_| "initialization thread failed")? {
            Ok((store, loaded)) => {
                assert!(winner.is_none());
                assert!(loaded.created_directory());
                winner = Some(store);
            }
            Err(error) => assert_eq!(error.reason, Error::Conflict, "{error}"),
        }
    }
    let mut winner = winner.ok_or("no original writer admitted")?;
    winner.commit(0, Zeroizing::new(b"one original writer".to_vec()))?;
    assert_eq!(Directory::open(&scratch.0)?.entries()?.count(), 1);
    Ok(())
}

#[test]
fn existing_unmarked_and_foreign_directories_are_not_initialized() -> Result {
    let scratch = Private::create()?;
    let parent = Directory::open(&scratch.0)?;
    let unmarked = parent.create_private_directory(OsStr::new("unmarked"))?;
    let original = unmarked.create_private_file(OsStr::new("foreign"))?;
    assert!(
        Store::open(
            Namespace::Identity,
            scratch.0.join("unmarked"),
            Limits::default()
        )
        .is_err()
    );
    assert!(unmarked.same_file(OsStr::new("foreign"), &original)?);
    assert_eq!(unmarked.entries()?.count(), 1);
    let (other, _) = Store::open(
        Namespace::Namestore,
        scratch.0.join("other"),
        Limits::default(),
    )?;
    drop(other);
    assert!(
        Store::open(
            Namespace::Identity,
            scratch.0.join("other"),
            Limits::default()
        )
        .is_err()
    );
    assert!(
        !scratch
            .0
            .join("other")
            .join(Namespace::Identity.lock())
            .exists()
    );
    Ok(())
}

#[test]
fn gns_resolution_and_publication_refuse_each_others_store() -> Result {
    let scratch = Private::create()?;
    for (owner, foreign) in [
        (Namespace::GnsPublication, Namespace::GnsResolutionExpiry),
        (Namespace::GnsResolutionExpiry, Namespace::GnsPublication),
    ] {
        let path = scratch.0.join(owner.image());
        let (mut store, _) = Store::open(owner, &path, Limits::default())?;
        store.commit(0, Zeroizing::new(b"owner data".to_vec()))?;
        drop(store);
        assert!(matches!(
            Store::open(foreign, &path, Limits::default()),
            Err(error) if error.stage == "foreign-namespace" && error.reason == Error::Authentication
        ));
        assert!(!path.join(foreign.lock()).exists());
        let (_, loaded) = Store::open(owner, &path, Limits::default())?;
        assert_eq!(loaded.into_body().as_slice(), b"owner data");
    }
    Ok(())
}

#[test]
fn replacing_the_canonical_name_fences_the_original_writer_and_keeps_first_cause() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("store");
    let (mut store, _) = Store::open(Namespace::Identity, &path, Limits::default())?;
    store.commit(0, Zeroizing::new(b"original".to_vec()))?;
    let parent = Directory::open(&path)?;
    let foreign = parent.create_private_file(OsStr::new("foreign"))?;
    parent.replace_file(
        OsStr::new("foreign"),
        &foreign,
        OsStr::new(Namespace::Identity.image()),
    )?;
    let first = store
        .commit(1, Zeroizing::new(b"must not publish".to_vec()))
        .err()
        .ok_or("foreign replacement must fence")?;
    assert_eq!(first.exposure, Exposure::Unknown);
    let again = store
        .commit(1, Zeroizing::new(b"never retried".to_vec()))
        .err()
        .ok_or("first cause is sticky")?;
    assert!(Arc::ptr_eq(&first, &again));
    assert!(parent.same_file(OsStr::new(Namespace::Identity.image()), &foreign)?);
    assert_eq!(store.generation(), 1);
    Ok(())
}

#[test]
fn recovery_retires_only_one_exact_recognized_pending_name() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("store");
    let (mut store, _) = Store::open(Namespace::TransportTcp, &path, Limits::default())?;
    store.commit(0, Zeroizing::new(b"canonical".to_vec()))?;
    drop(store);
    let directory = Directory::open(&path)?;
    let pending_name = format!("{}0000000000000002", Namespace::TransportTcp.temporary());
    let pending = directory.create_private_file(OsStr::new(&pending_name))?;
    drop(pending);
    let (store, loaded) = Store::open(Namespace::TransportTcp, &path, Limits::default())?;
    assert_eq!(loaded.recovered_temporaries(), 1);
    assert_eq!(loaded.into_body().as_slice(), b"canonical");
    assert!(!path.join(pending_name).exists());
    drop(store);
    let unknown = directory.create_private_file(OsStr::new("unexpected"))?;
    assert!(Store::open(Namespace::TransportTcp, &path, Limits::default()).is_err());
    assert!(directory.same_file(OsStr::new("unexpected"), &unknown)?);
    Ok(())
}
