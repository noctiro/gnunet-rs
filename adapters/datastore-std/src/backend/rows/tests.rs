use super::*;
use gnunet_datastore::backend::Meta;
use gnunet_wire::official::AbsoluteTime;

fn row(uid: u64) -> Stored {
    Stored {
        meta: Meta {
            uid,
            key: [0; 64],
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            expiration: AbsoluteTime::NEVER,
        },
        len: 1,
        digest: [0; 32],
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible setup precedes assertions about live UID order and rank"
)]
fn cross_page_eviction_reclaims_pages_and_keeps_exact_ranks() -> Result<(), TryReserveError> {
    let mut rows = Rows::default();
    let page = PAGE_ROWS as u64;
    let last = page * 10;
    for uid in (2..=last).step_by(2) {
        rows.prepare_append(row(uid))?.publish();
    }
    let before = rows.pages.len();
    drop(rows.prepare_append(row(last + 2))?);
    assert_eq!(rows.pages.len(), before);
    assert!(rows.get(last + 2).is_none());

    // Empty complete pages, thin several others, and include absent UIDs.
    let delete = |uid: u64| uid <= page * 4 || !uid.is_multiple_of(8);
    let mut removed = Vec::new();
    rows.delete_sorted((1..=last).filter(|uid| delete(*uid)), |row| {
        removed.push(row.meta.uid);
    });
    let survivors = (2..=last)
        .step_by(2)
        .filter(|uid| !delete(*uid))
        .collect::<Vec<_>>();
    assert!(
        removed
            .into_iter()
            .eq((2..=last).step_by(2).filter(|uid| delete(*uid)))
    );
    assert!(rows.pages.len() < before);
    assert!(
        rows.iter()
            .map(|row| row.meta.uid)
            .eq(survivors.iter().copied())
    );
    for (rank, &uid) in survivors.iter().enumerate() {
        assert_eq!(rows.by_rank(rank).map(|row| row.meta.uid), Some(uid));
        let from = rows.at_or_after(uid - 1);
        assert_eq!(from.len(), survivors.len() - rank);
        assert!(
            from.map(|row| row.meta.uid)
                .eq(survivors[rank..].iter().copied())
        );
    }
    assert!(rows.by_rank(survivors.len()).is_none());
    assert_eq!(rows.at_or_after(last + 1).len(), 0);

    rows.prepare_append(row(last + 2))?.publish();
    assert_eq!(
        rows.by_rank(survivors.len()).map(|row| row.meta.uid),
        Some(last + 2)
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible row setup precedes assertions about committed replication ranks"
)]
fn replication_ranks_survive_replacement_deletion_and_page_merge() -> Result<(), TryReserveError> {
    let mut rows = Rows::default();
    let page = PAGE_ROWS as u64;
    let last = 3 * page;
    let assert_top = |rows: &Rows, expected: &[u64]| {
        for (rank, &uid) in expected.iter().enumerate() {
            assert_eq!(
                rows.highest_replication(|count| {
                    assert_eq!(count, expected.len());
                    rank
                })
                .map(|row| row.meta.uid),
                Some(uid)
            );
        }
        assert!(rows.highest_replication(|_| expected.len()).is_none());
    };
    assert_top(&rows, &[]);

    for uid in 1..=last {
        let mut row = row(uid);
        row.meta.replication = if [2, page + 2, 2 * page + 2].contains(&uid) {
            9
        } else if uid == 3 || uid == page + 4 {
            7
        } else {
            0
        };
        rows.prepare_append(row)?.publish();
    }
    assert_top(&rows, &[2, page + 2, 2 * page + 2]);

    let mut promoted = row(page + 1);
    promoted.meta.replication = u32::MAX;
    let _cancelled = rows.prepare_replace(promoted);
    assert_top(&rows, &[2, page + 2, 2 * page + 2]);
    if let Some(replacement) = rows.prepare_replace(promoted) {
        replacement.publish();
    }
    assert_top(&rows, &[page + 1]);
    promoted.meta.replication = 9;
    if let Some(replacement) = rows.prepare_replace(promoted) {
        replacement.publish();
    }
    assert_top(&rows, &[2, page + 1, page + 2, 2 * page + 2]);
    promoted.meta.replication = 0;
    if let Some(replacement) = rows.prepare_replace(promoted) {
        replacement.publish();
    }
    assert_top(&rows, &[2, page + 2, 2 * page + 2]);

    rows.delete_sorted(
        (1..=last).filter(|uid| *uid == 2 || (4..=2 * page + 2).contains(uid)),
        |_| {},
    );
    assert_eq!(rows.pages.len(), 1);
    assert_top(&rows, &[3]);
    rows.delete_sorted([3].into_iter(), |_| {});
    let zeros = core::iter::once(1)
        .chain(2 * page + 3..=last)
        .collect::<Vec<_>>();
    assert_top(&rows, &zeros);
    Ok(())
}
