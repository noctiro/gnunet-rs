use super::*;
use crate::backend::{Limits, Mutation, codec};
use gnunet_datastore::backend::Meta;
use gnunet_wire::official::AbsoluteTime;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible index setup precedes assertions about the selected UIDs"
)]
fn sparse_and_dense_keys_keep_live_uid_order_and_random_rank() -> TestResult {
    let dense = [1; 64];
    let sparse = [2; 64];
    let rows = (1..=24)
        .map(|uid| Stored {
            meta: Meta {
                uid,
                key: match uid {
                    1..=16 => dense,
                    19 | 20 | 22 | 24 => sparse,
                    _ => [3; 64],
                },
                kind: if uid % 2 == 0 { 2 } else { 1 },
                priority: 0,
                replication: 0,
                anonymity: 0,
                expiration: AbsoluteTime::from_micros(1),
            },
            len: 1,
            digest: [0; 32],
        })
        .collect::<Vec<_>>();
    let mut checkpoint = Vec::new();
    codec::write_snapshot(&mut checkpoint, &rows, 4, 24)?;
    let snapshot = codec::read_snapshot(checkpoint.as_slice(), Limits::default())?;
    let mut index = Index::from_snapshot(snapshot)?;
    let limits = Limits::default();
    let change = index.validate(Mutation::delete(&[6, 20]), 24, limits)?;
    index.transact(change, 5, limits, |_| {}, || Ok(()))?;

    let get = |key: Option<&[u8; 64]>, kind, next_uid, random, bits| {
        index
            .select(
                Selection::Get {
                    key,
                    kind,
                    next_uid,
                    random,
                },
                bits,
            )
            .map(|row| row.map(|row| row.meta.uid))
    };

    assert_eq!(get(Some(&dense), 2, 6, false, 0)?, Some(8));
    assert_eq!(get(Some(&dense), 2, 16, false, 0)?, Some(16));
    assert_eq!(get(Some(&dense), 2, 17, false, 0)?, None);
    assert_eq!(get(Some(&dense), 2, u64::MAX, true, 1 << 63)?, Some(10));
    assert_eq!(get(Some(&dense), 2, u64::MAX, true, u64::MAX)?, Some(16));

    assert_eq!(get(Some(&sparse), 2, 0, false, 0)?, Some(22));
    assert_eq!(get(Some(&sparse), 0, 20, false, 0)?, Some(22));
    assert_eq!(get(Some(&sparse), 1, 20, false, 0)?, None);
    assert_eq!(get(Some(&sparse), 2, u64::MAX, true, 0)?, Some(22));
    assert_eq!(get(Some(&sparse), 0, u64::MAX, true, 0)?, Some(19));
    assert_eq!(get(Some(&sparse), 2, u64::MAX, true, u64::MAX)?, Some(24));

    assert_eq!(get(None, 0, 6, false, 0)?, Some(7));
    assert_eq!(get(None, 0, u64::MAX, true, u64::MAX)?, Some(24));
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible transactions precede assertions about exact key identity and cancellation"
)]
fn colliding_keys_preserve_exact_ranks_and_failed_insertions_leave_no_member() -> TestResult {
    let mut index = Index {
        keys: super::super::Keys::with_collisions(),
        ..Index::empty()
    };
    let alpha = [1; 64];
    let beta = [2; 64];
    let missing = [3; 64];
    let limits = Limits::default();
    let row = |uid, key| {
        Stored {
            meta: Meta {
                uid,
                key,
                kind: 7,
                priority: 0,
                replication: 0,
                anonymity: 0,
                expiration: AbsoluteTime::from_micros(1),
            },
            len: 1,
            digest: [0; 32],
        }
    };
    let insert = |index: &mut Index, uid, key| -> Result<(), Error> {
        let candidate = row(uid, key);
        let change = index.validate(Mutation::upsert(&candidate), uid, limits)?;
        index.transact(change, uid, limits, |_| {}, || Ok(()))
    };
    let pick = |index: &Index, key, bits| {
        index
            .select(
                Selection::Get {
                    key: Some(key),
                    kind: 0,
                    next_uid: u64::MAX,
                    random: true,
                },
                bits,
            )
            .map(|found| found.map(|row| row.meta.uid))
    };

    insert(&mut index, 1, alpha)?;
    let candidate = row(2, beta);
    let change = index.validate(Mutation::upsert(&candidate), 2, limits)?;
    assert!(
        index
            .transact(
                change,
                2,
                limits,
                |_| {},
                || { Err(Error::protocol("fixture-aborted", ProtocolError::Capacity)) }
            )
            .is_err()
    );
    assert_eq!(index.sequence, 1);
    assert_eq!(index.key_rows(&beta).count(), 0);
    assert_eq!(pick(&index, &alpha, u64::MAX)?, Some(1));

    insert(&mut index, 2, alpha)?;
    assert_eq!(pick(&index, &beta, u64::MAX)?, None);
    insert(&mut index, 3, beta)?;
    insert(&mut index, 4, beta)?;
    insert(&mut index, 5, alpha)?;
    assert_eq!(pick(&index, &alpha, 0)?, Some(1));
    assert_eq!(pick(&index, &alpha, u64::MAX)?, Some(5));
    assert_eq!(pick(&index, &beta, 0)?, Some(3));
    assert_eq!(pick(&index, &beta, u64::MAX)?, Some(4));
    assert_eq!(pick(&index, &missing, u64::MAX)?, None);

    let change = index.validate(Mutation::delete(&[1, 3, 5]), 5, limits)?;
    index.transact(change, 6, limits, |_| {}, || Ok(()))?;
    let change = index.validate(Mutation::delete(&[4]), 5, limits)?;
    index.transact(change, 7, limits, |_| {}, || Ok(()))?;
    assert_eq!(
        index
            .key_rows(&alpha)
            .map(|row| row.meta.uid)
            .collect::<Vec<_>>(),
        [2]
    );
    assert_eq!(pick(&index, &beta, 0)?, None);
    assert_eq!(
        index.keys.candidates(&alpha).map(|bucket| bucket.uniform()),
        Some(true)
    );
    Ok(())
}
