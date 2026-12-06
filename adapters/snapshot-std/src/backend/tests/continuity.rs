use super::*;

const NAMESPACE: Namespace = Namespace::GnsPublication;

#[test]
fn continued_recovery_never_recreates_or_locks_a_replacement_writer() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("publisher");
    let limits = Limits::default();
    let mut continuity = Continuity::default();
    continuity.with_durable(NAMESPACE, &path, limits, |update, _| {
        update.commit(Zeroizing::new(b"committed".to_vec()))
    })??;

    let (cooperating, _) = Store::open_durable(NAMESPACE, &path, limits)?;
    assert!(matches!(
        continuity.with_durable(NAMESPACE, &path, limits, |_, _| ()),
        Err(error) if error.can_retry_open()
    ));
    drop(cooperating);
    let lock = path.join(NAMESPACE.lock());
    fs::remove_file(&lock)?;
    assert!(matches!(
        continuity.with_durable(NAMESPACE, &path, limits, |_, _| ()),
        Err(error) if error.stage == "writer-open"
    ));
    assert!(!lock.exists());

    let directory = Directory::open(&path)?;
    // Even a contended replacement is a stale namespace, not a busy writer.
    // The original opened identity remains distinct after unlink and recreate.
    let replacement = directory.create_private_file(OsStr::new(NAMESPACE.lock()))?;
    let _lease = ExclusiveFile::try_lock(replacement)?;
    assert!(matches!(
        continuity.with_durable(NAMESPACE, &path, limits, |_, _| ()),
        Err(error) if error.reason == Error::Stale && !error.can_retry_open()
    ));
    Ok(())
}

#[test]
fn older_image_refuses_recovery_before_pending_retirement() -> Result {
    let scratch = Private::create()?;
    let path = scratch.0.join("publisher");
    let limits = Limits::default();
    let mut continuity = Continuity::default();
    continuity.with_durable(NAMESPACE, &path, limits, |update, _| {
        update.commit(Zeroizing::new(b"older".to_vec()))
    })??;
    let image = path.join(NAMESPACE.image());
    let older = scratch.0.join("previous");
    fs::copy(&image, &older)?;
    continuity.with_durable(NAMESPACE, &path, limits, |update, _| {
        update.commit(Zeroizing::new(b"successor".to_vec()))
    })??;

    fs::rename(&older, &image)?;
    let directory = Directory::open(&path)?;
    let pending = format!("{}{:016x}", NAMESPACE.temporary(), 3);
    let temporary_bytes = b"incomplete replacement";
    {
        use io::Write;
        directory
            .create_private_file(OsStr::new(&pending))?
            .write_all(temporary_bytes)?;
    }
    let before = fs::read(&image)?;
    assert!(matches!(
        continuity.with_durable(NAMESPACE, &path, limits, |_, _| ()),
        Err(error) if error.reason == Error::Stale && error.stage == "continuity-image"
    ));
    assert_eq!(fs::read(path.join(pending))?, temporary_bytes);
    assert_eq!(fs::read(image)?, before);
    Ok(())
}
