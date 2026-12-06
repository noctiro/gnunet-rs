//! The durable owner reclaims only the exact expired rows it stages.

use super::*;
use core::num::NonZeroU64;

fn withdrawal(
    key: &SecretKey,
    label: &[u8],
    serial: u64,
    until: u64,
    records: &[RecordData<'_>],
) -> Result<Row, Error> {
    Row::restore(
        Zone::new(key.try_clone_secret()),
        label.to_vec(),
        OwnedRecords::serialize(records, limits().record_bytes)?,
        None,
        serial,
        Some(NonZeroU64::new(until).ok_or(Error::InvalidInput)?),
    )
}

#[test]
fn retirement_reuses_capacity_and_keeps_the_monitor_revision() -> Result<(), Error> {
    let removal = mock()?;
    let kept = mock_with(0x48)?;
    let tombstone = RecordData {
        record_type: RecordType::TOMBSTONE,
        flags: RecordFlags::PRIVATE.union(RecordFlags::MAINTENANCE),
        expiration_time: 170,
        data: &[],
    };
    let mut core = Core::new(
        Limits {
            rows: 4,
            zones: 2,
            batch: 1,
            ..limits()
        },
        vec![
            withdrawal(&removal, b"bare", 9, 150, &[])?,
            withdrawal(&removal, b"floor", 10, 100, &[tombstone])?,
            withdrawal(&kept, b"forever", 11, u64::MAX, &[])?,
            withdrawal(&kept, b"recreated", 12, 100, &[text(b"live")])?,
        ],
        critical,
    )?;
    let mut monitor = Monitor::new(&core, None, false, Filter::NONE, StreamLimits::default())?;
    assert_eq!(monitor.prepare(&core, 150)?, StreamProgress::Prepared);
    admitted_monitor(&mut monitor)?;
    assert_eq!(
        core.next_withdrawal_retirement().map(NonZeroU64::get),
        Some(151)
    );
    assert!(core.retire_withdrawals(150)?.is_none());
    assert!(matches!(
        batch(&mut core, &kept, &[(b"new", &[text(b"fresh")])], true),
        Err(Error::Capacity)
    ));

    let tx = core.retire_withdrawals(171)?.ok_or(Error::NotReady)?;
    let stage = core.staged().ok_or(Error::NotReady)?;
    assert_eq!(stage.kind, ChangeKind::RetireWithdrawals);
    assert_eq!(stage.before.rows().len(), 4);
    assert_eq!(stage.after.rows().len(), 3);
    {
        let persistence = stage.persistence();
        let mut edits = persistence.rows_to_persist();
        let edit = edits.next().ok_or(Error::NotReady)??;
        assert_eq!(edit.before.map(Row::label), Some(b"bare".as_slice()));
        assert!(edit.after.is_none() && edits.next().is_none());
    }
    core.abort(&tx, Code::BACKEND_FAILED)?;
    assert_eq!(core.snapshot()?.rows().len(), 4);

    for (revision, expected) in [b"bare".as_slice(), b"floor"].into_iter().enumerate() {
        let tx = core.retire_withdrawals(171)?.ok_or(Error::NotReady)?;
        core.queued(&tx)?;
        let commit = core.commit(&tx)?;
        assert!(commit.reply.is_none());
        assert!(commit.change.is_empty());
        assert!(
            !core
                .snapshot()?
                .rows()
                .iter()
                .any(|row| row.label() == expected)
        );
        monitor.offer(commit.change).map_err(|(error, _)| error)?;
        assert_eq!(monitor.prepare(&core, 171)?, StreamProgress::Idle);
        assert_eq!(monitor.queued_revision(), (revision + 1) as u64);
    }
    assert!(core.next_withdrawal_retirement().is_none());
    let new_zone = mock_with(0x54)?;
    let decision = batch(&mut core, &new_zone, &[(b"new", &[text(b"fresh")])], true)?;
    let commit = committed(&mut core, decision)?;
    generic_commit(&commit, Code::NONE)?;
    let snapshot = core.snapshot()?;
    let mut rows = snapshot.rows().iter();
    assert_eq!(rows.next().ok_or(Error::Conflict)?.label(), b"forever");
    assert_eq!(rows.next().ok_or(Error::Conflict)?.label(), b"recreated");
    let new = rows.next().ok_or(Error::Conflict)?;
    assert_eq!((new.serial(), new.label()), (13, b"new".as_slice()));
    assert!(rows.next().is_none());
    Ok(())
}
