//! Rooted transactions use a real private directory and native naming barriers.

use super::*;
use std::path::Path;

const OBJECTS: ObjectLimits = ObjectLimits {
    count: 2,
    bytes: 16,
    total_bytes: 20,
};

type Opened = (Store, Loaded<Option<Vec<u8>>>);

fn open(path: &Path) -> std::result::Result<Opened, Failure> {
    Store::open_selected_decoded(
        Namespace::Messenger,
        path,
        Limits::default(),
        OBJECTS,
        |body| {
            let mut checkpoint = vec![0; body.remaining()];
            body.read_exact(&mut checkpoint)?;
            Ok(checkpoint)
        },
    )
}

fn bytes(value: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(value.to_vec())
}

#[test]
fn checkpoint_cuts_carry_and_replace_only_selected_objects() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("history");
    let (mut store, loaded) = open(&path)?;
    store.commit(0, bytes(b"first checkpoint"))?;
    let cut = SnapshotCut::append_object(bytes(b"second checkpoint"), bytes(b"first page"));
    if loaded.directory_sync() == DirectorySync::Unavailable {
        let refused = store
            .commit_cut(1, cut)
            .err()
            .ok_or("object write has no naming barrier")?;
        assert_eq!(refused.exposure, Exposure::NotPublished);
        assert_eq!(store.generation(), 1);
        return Ok(());
    }
    assert_eq!(store.commit_cut(1, cut)?.generation(), 2);
    let first = store
        .selected_objects()?
        .next()
        .ok_or("missing selected page")?;
    store.commit(2, bytes(b"third checkpoint"))?;
    assert_eq!(store.read_object(&first)?.as_slice(), b"first page");
    let cut = SnapshotCut::replace_object(
        bytes(b"fourth checkpoint"),
        first.clone(),
        bytes(b"edited page"),
    );
    store.commit_cut(3, cut)?;
    assert!(
        matches!(store.read_object(&first), Err(error) if error.stage == "object-not-selected")
    );
    assert!(path.join("snapshot.object.0000000000000002").exists());
    drop(store);

    let (store, loaded) = open(&path)?;
    assert_eq!(loaded.generation(), 4);
    assert_eq!(
        loaded.into_body().as_deref(),
        Some(b"fourth checkpoint".as_slice())
    );
    let selected = store.selected_objects()?.collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    assert_eq!(store.read_object(&selected[0])?.as_slice(), b"edited page");
    assert!(!path.join("snapshot.object.0000000000000002").exists());
    drop(store);

    fs::write(
        path.join("snapshot.object.0000000000000004"),
        b"alteredpage",
    )?;
    assert!(matches!(open(&path), Err(error) if error.stage == "object-checksum"));
    Ok(())
}

#[cfg(feature = "worker")]
#[test]
fn worker_serializes_verified_reads_and_object_replacement() -> Result {
    use crate::worker::Worker;
    use std::future::poll_fn;

    let scratch = Private::create()?;
    let (mut store, loaded) = open(&scratch.0.join("history"))?;
    if loaded.directory_sync() == DirectorySync::Unavailable {
        return Ok(());
    }
    store.commit_cut(
        0,
        SnapshotCut::append_object(bytes(b"root 1"), bytes(b"page 1")),
    )?;
    let first = store
        .selected_objects()?
        .next()
        .ok_or("missing selected page")?;
    let mut worker = Worker::start(store)?;
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            worker.submit_object_read(&first)?;
            let cut =
                SnapshotCut::replace_object(bytes(b"root 2"), first.clone(), bytes(b"page 2"));
            let (error, cut) = worker
                .submit_cut(1, cut)
                .err()
                .ok_or("write admitted before the original read was observed")?;
            assert_eq!(error, gnunet_types::Error::WouldBlock);
            let (id, page) = poll_fn(|cx| worker.poll_object_read(cx))
                .await?
                .ok_or("missing object read")?
                .into_parts();
            assert_eq!(id, first);
            assert_eq!(page?.as_slice(), b"page 1");

            let job = worker.submit_cut(1, cut).map_err(|(error, _)| error)?;
            let completion = poll_fn(|cx| worker.poll(cx))
                .await?
                .ok_or("missing commit")?;
            let second = completion
                .selected_object()
                .ok_or("missing selected object receipt")?
                .clone();
            let (written, receipt) = completion.into_parts();
            assert_eq!(written, job);
            assert_eq!(receipt?.generation(), 2);
            worker.submit_object_read(&first)?;
            let (_, read) = poll_fn(|cx| worker.poll_object_read(cx))
                .await?
                .ok_or("missing stale read result")?
                .into_parts();
            assert!(matches!(read, Err(error) if error.stage == "object-not-selected"));
            worker.submit_object_read(&second)?;
            let (selected, read) = poll_fn(|cx| worker.poll_object_read(cx))
                .await?
                .ok_or("missing new object read")?
                .into_parts();
            assert_eq!(selected, second);
            assert_eq!(read?.as_slice(), b"page 2");
            assert_eq!(worker.shutdown(|_| {}).await?.generation, 2);
            Ok(())
        })
}

#[test]
fn recovery_uses_disk_root_after_both_sides_of_replacement_failure() -> Result {
    use std::sync::atomic::{AtomicU8, Ordering};

    let scratch = Private::create()?;
    let path = scratch.0.join("history");
    let (mut store, loaded) = open(&path)?;
    if loaded.directory_sync() == DirectorySync::Unavailable {
        return Ok(());
    }
    store.commit_cut(
        0,
        SnapshotCut::append_object(bytes(b"before"), bytes(b"original page")),
    )?;
    let first = store
        .selected_objects()?
        .next()
        .ok_or("missing original page")?;
    let cut = SnapshotCut::replace_object(
        Body::encoded(2, |out| out.write_all(b"x")),
        first.clone(),
        bytes(b"unreached page"),
    );
    let failed = store
        .commit_cut(1, cut)
        .err()
        .ok_or("truncated checkpoint published")?;
    assert_eq!(failed.exposure, Exposure::NotPublished);
    let second_name = path.join("snapshot.object.0000000000000002");
    assert!(second_name.exists());
    drop(store);

    let (mut store, loaded) = open(&path)?;
    assert_eq!(loaded.generation(), 1);
    assert_eq!(loaded.into_body().as_deref(), Some(b"before".as_slice()));
    assert!(!second_name.exists());
    assert!(matches!(store.read_object(&first), Err(error) if error.stage == "object-owner"));
    let first = store
        .selected_objects()?
        .next()
        .ok_or("missing original page")?;
    assert_eq!(store.read_object(&first)?.as_slice(), b"original page");
    let byte = AtomicU8::new(42);
    let checkpoint = Body::encoded(1, move |out| {
        out.write_all(&[byte.fetch_add(1, Ordering::Relaxed)])
    });
    let cut = SnapshotCut::replace_object(checkpoint, first.clone(), bytes(b"replacement page"));
    let failed = store
        .commit_cut(1, cut)
        .err()
        .ok_or("readback disagreement accepted")?;
    assert_eq!(failed.exposure, Exposure::Unknown);
    assert_eq!(failed.stage, "readback-mismatch");
    assert_eq!(store.generation(), 1);
    assert!(store.selected_objects().is_err());
    assert!(store.read_object(&first).is_err());
    let first_name = path.join("snapshot.object.0000000000000001");
    assert!(first_name.exists() && second_name.exists());
    drop(store);

    let (store, loaded) = open(&path)?;
    assert_eq!(loaded.generation(), 2);
    assert_eq!(loaded.into_body().as_deref(), Some([42].as_slice()));
    assert!(!first_name.exists());
    let recovered = store
        .selected_objects()?
        .next()
        .ok_or("new selection missing")?;
    assert_eq!(
        store.read_object(&recovered)?.as_slice(),
        b"replacement page"
    );
    Ok(())
}
