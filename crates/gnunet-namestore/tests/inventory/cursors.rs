//! Serial views belong to the original snapshot and output admission.

use super::*;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The iterator must skip unrelated zones without changing credit or serial order."
)]
fn scoped_iterator_preserves_its_original_serials_and_only_scans_selected_rows() -> Result<(), Error>
{
    let own = mock()?;
    let foreign = mock_with(0x24)?;
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&foreign, b"another", 1, text(b"outside"))?,
            recovered(&own, b"zulu", 2, text(b"original"))?,
            recovered(&foreign, b"separator", 3, text(b"outside"))?,
            recovered(
                &own,
                b"expired",
                4,
                RecordData {
                    expiration_time: 99,
                    ..text(b"expired")
                },
            )?,
            recovered(&foreign, b"shared", 5, text(b"outside"))?,
            recovered(&own, b"alpha", 6, text(b"last"))?,
            recovered(&foreign, b"other", 7, text(b"outside"))?,
        ],
        critical,
    )?;
    let mut cursor = ZoneIterator::new(
        &core,
        42,
        Some(own.view()?),
        Filter::NONE,
        StreamLimits {
            scan_rows: 1,
            ..StreamLimits::default()
        },
    )?;
    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Prepared);
    let rejected = cursor.prepared().ok_or(Error::NotReady)?.write.clone();
    cursor.reject_prepared(&rejected)?;
    let decision = batch(&mut core, &own, &[(b"zulu", &[text(b"replacement")])], true)?;
    generic(&committed(&mut core, decision)?.reply, Code::NONE)?;

    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Prepared);
    let prepared = cursor.prepared().ok_or(Error::NotReady)?;
    let Item::Record { query, request: 42 } = prepared.item else {
        return Err(Error::Malformed);
    };
    assert_eq!(query.label(), b"zulu");
    assert_eq!(
        query
            .records()?
            .records()
            .iter()
            .next()
            .ok_or(Error::NotFound)??,
        text(b"original")
    );
    let write = prepared.write.clone();
    assert!(matches!(
        cursor.queued(&rejected),
        Err(Error::StaleGeneration)
    ));
    cursor.queued(&write)?;
    cursor.exposed(&write)?;
    cursor.written(&write)?;

    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::WaitCredit);
    cursor.grant(1)?;
    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Advanced);
    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Prepared);
    let prepared = cursor.prepared().ok_or(Error::NotReady)?;
    let Item::Record { query, request: 42 } = prepared.item else {
        return Err(Error::Malformed);
    };
    assert_eq!(query.label(), b"alpha");
    let write = prepared.write.clone();
    cursor.queued(&write)?;
    cursor.exposed(&write)?;
    cursor.written(&write)?;

    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Prepared);
    let end = cursor.prepared().ok_or(Error::NotReady)?;
    assert!(matches!(end.item, Item::End { request: 42 }));
    let write = end.write.clone();
    cursor.queued(&write)?;
    cursor.exposed(&write)?;
    cursor.written(&write)?;
    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Finished);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "An absent initial zone must still select its later live records after SYNC."
)]
fn empty_initial_zone_synchronizes_then_receives_its_new_records() -> Result<(), Error> {
    let own = mock()?;
    let foreign = mock_with(0x24)?;
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&foreign, b"one", 1, text(b"outside"))?,
            recovered(&foreign, b"two", 2, text(b"outside"))?,
        ],
        critical,
    )?;
    let mut monitor = Monitor::new(
        &core,
        Some(own.view()?),
        true,
        Filter::NONE,
        StreamLimits {
            scan_rows: 1,
            ..StreamLimits::default()
        },
    )?;
    let other = batch(&mut core, &foreign, &[(b"one", &[text(b"outside")])], true)?;
    monitor
        .offer(committed(&mut core, other)?.change)
        .map_err(|(error, _)| error)?;
    let new = batch(&mut core, &own, &[(b"one", &[text(b"inside")])], true)?;
    monitor
        .offer(committed(&mut core, new)?.change)
        .map_err(|(error, _)| error)?;

    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    assert!(matches!(
        monitor.prepared().ok_or(Error::NotReady)?.item,
        Item::Sync
    ));
    admitted_monitor(&mut monitor)?;
    assert_eq!(monitor.queued_revision(), 0);
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Advanced);
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Advanced);
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    let prepared = monitor.prepared().ok_or(Error::NotReady)?;
    let Item::Record { query, request: 0 } = prepared.item else {
        return Err(Error::Malformed);
    };
    assert_eq!(query.label(), b"one");
    assert!(query.zone().secret().constant_time_eq(&own));
    admitted_monitor(&mut monitor)?;
    assert_eq!(monitor.queued_revision(), 2);
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Idle);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The zone bound must use the final rows, including physical removals."
)]
fn removing_the_last_row_of_a_zone_releases_its_partition() -> Result<(), Error> {
    let own = mock()?;
    let foreign = mock_with(0x24)?;
    let replacement = mock_with(0x66)?;
    let private = RecordData {
        flags: RecordFlags::PRIVATE,
        ..text(b"stored")
    };
    let mut configured = limits();
    configured.zones = 2;
    let mut core = Core::new(
        configured,
        vec![
            recovered(&own, b"one", 1, private)?,
            recovered(&foreign, b"one", 2, private)?,
        ],
        critical,
    )?;
    let add = [(b"one".as_slice(), core::slice::from_ref(&private))];
    assert!(matches!(
        batch(&mut core, &replacement, &add, true),
        Err(Error::Capacity)
    ));
    let removed = batch(&mut core, &own, &[(b"one", &[])], true)?;
    generic(&committed(&mut core, removed)?.reply, Code::NONE)?;
    assert!(
        core.lookup(foreign.view()?, b"one", Filter::NONE, 100)?
            .found()
    );
    assert!(!core.lookup(own.view()?, b"one", Filter::NONE, 100)?.found());
    let inserted = batch(&mut core, &replacement, &add, true)?;
    generic(&committed(&mut core, inserted)?.reply, Code::NONE)?;
    assert!(
        core.lookup(replacement.view()?, b"one", Filter::NONE, 100)?
            .found()
    );
    Ok(())
}
