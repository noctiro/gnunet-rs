//! SQL projections and mutations for one bounded DATASTORE dataset.

mod reclaim;
mod schema;

use super::{Fault, MAX_VALUE_BYTES, Meta, Put, PutPolicy, PutReport, RowLimits, Selection, Usage};
use gnunet_datastore::backend::{Maintenance, MaintenancePolicy};
use gnunet_postgres_host::{
    OperationError as Error,
    bigint::{decode_u64 as unsigned, encode_u64 as signed},
};
use gnunet_wire::official::AbsoluteTime;
use sha2::{Digest, Sha256};
use tokio_postgres::{GenericClient, Row, Transaction, types::FromSql};

fn get<'a, T: FromSql<'a>>(row: &'a Row, field: &'static str) -> Result<T, Error> {
    row.try_get(field)
        .map_err(|source| Error::database("decode-row", source))
}

fn count(row: &Row, field: &'static str) -> Result<u64, Error> {
    u64::try_from(get::<i64>(row, field)?).map_err(|source| Error::new("decode-count", source))
}

fn field_u32(row: &Row, field: &'static str) -> Result<u32, Error> {
    u32::try_from(get::<i64>(row, field)?).map_err(|source| Error::new("decode-metadata", source))
}

fn size(row: &Row) -> Result<usize, Error> {
    let value = usize::try_from(get::<i32>(row, "value_bytes")?)
        .map_err(|source| Error::new("decode-size", source))?;
    if value > MAX_VALUE_BYTES {
        return Err(Error::new("decode-size", Fault::TooLarge));
    }
    Ok(value)
}

fn exactly(count: u64, expected: u64) -> Result<(), Error> {
    if count == expected {
        Ok(())
    } else {
        Err(Error::new("affected-rows", Fault::Conflict).retire())
    }
}

pub(super) async fn initialize(db: &Transaction<'_>) -> Result<(Usage, bool), Error> {
    let created = schema::check(db).await?;
    let row = db.query_one(
        "SELECT count(*) AS entries, coalesce(sum(value_bytes), 0) AS bytes FROM gnunet_rust_datastore_v1.rows",
        &[],
    )
    .await
    .map_err(|source| Error::database("read-usage", source))?;
    let usage = Usage {
        entries: count(&row, "entries")?,
        value_bytes: count(&row, "bytes")?,
    };
    usage
        .charged()
        .map_err(|source| Error::new("read-usage", source))?;
    Ok((usage, created))
}

pub(super) struct Selected {
    pub(super) meta: Meta,
    pub(super) len: usize,
    digest: [u8; 32],
}

impl Selected {
    fn decode(row: &Row) -> Result<Self, Error> {
        let uid = unsigned(get(row, "uid")?);
        if uid == 0 {
            return Err(Error::new("decode-uid", Fault::Malformed));
        }
        Ok(Self {
            meta: Meta {
                uid,
                key: get::<&[u8]>(row, "key")?
                    .try_into()
                    .map_err(|source| Error::new("decode-key", source))?,
                kind: field_u32(row, "kind")?,
                priority: field_u32(row, "priority")?,
                anonymity: field_u32(row, "anonymity")?,
                replication: field_u32(row, "replication")?,
                expiration: AbsoluteTime::from_micros(unsigned(get(row, "expiration")?)),
            },
            len: size(row)?,
            digest: get::<&[u8]>(row, "digest")?
                .try_into()
                .map_err(|source| Error::new("decode-digest", source))?,
        })
    }
}

fn rank(random: u64, count: u64) -> Result<i64, Error> {
    i64::try_from((u128::from(random) * u128::from(count)) >> 64)
        .map_err(|source| Error::new("selection-rank", source))
}

pub(super) async fn select(
    db: &impl GenericClient,
    selection: Selection<'_>,
    random: u64,
) -> Result<Option<Selected>, Error> {
    let row = match selection {
        Selection::Get { key, kind, next_uid, random: randomly } => {
            let key = key.map(|key| key.as_slice());
            let kind = (kind != 0).then_some(i64::from(kind));
            let (cursor, offset) = if randomly {
                let count_row = db.query_one(
                    "SELECT count(*) AS entries FROM gnunet_rust_datastore_v1.rows \
                     WHERE ($1::bytea IS NULL OR key = $1) AND ($2::bigint IS NULL OR kind = $2)",
                    &[&key, &kind],
                ).await.map_err(|source| Error::database("count-matches", source))?;
                (signed(0), rank(random, count(&count_row, "entries")?)?)
            } else {
                (signed(next_uid), 0)
            };
            db.query_opt(
                "SELECT uid, key, digest, kind, priority, anonymity, replication, expiration, value_bytes \
                 FROM gnunet_rust_datastore_v1.rows \
                 WHERE ($1::bytea IS NULL OR key = $1) AND ($2::bigint IS NULL OR kind = $2) \
                   AND uid >= $3 ORDER BY uid LIMIT 1 OFFSET $4",
                &[&key, &kind, &cursor, &offset],
            ).await
        }
        Selection::ZeroAnonymity { kind: 0, .. } => {
            return Err(Error::new("zero-anonymity-kind", Fault::InvalidInput));
        }
        Selection::ZeroAnonymity { kind, next_uid } => db.query_opt(
            "SELECT uid, key, digest, kind, priority, anonymity, replication, expiration, value_bytes \
             FROM gnunet_rust_datastore_v1.rows \
             WHERE anonymity = 0 AND kind = $1 AND uid >= $2 ORDER BY uid LIMIT 1",
            &[&i64::from(kind), &signed(next_uid)],
        ).await,
        Selection::Replication => {
            let top = db.query_one(
                "SELECT max(replication) AS replication FROM gnunet_rust_datastore_v1.rows",
                &[],
            ).await.map_err(|source| Error::database("replication-max", source))?;
            let Some(score) = get::<Option<i64>>(&top, "replication")? else {
                return Ok(None);
            };
            let count_row = db.query_one(
                "SELECT count(*) AS entries FROM gnunet_rust_datastore_v1.rows WHERE replication = $1",
                &[&score],
            ).await.map_err(|source| Error::database("replication-count", source))?;
            let offset = rank(random, count(&count_row, "entries")?)?;
            db.query_opt(
                "SELECT uid, key, digest, kind, priority, anonymity, replication, expiration, value_bytes \
                 FROM gnunet_rust_datastore_v1.rows \
                 WHERE replication = $1 ORDER BY uid LIMIT 1 OFFSET $2",
                &[&score, &offset],
            ).await
        }
    }.map_err(|source| Error::database("select", source))?;
    row.as_ref().map(Selected::decode).transpose()
}

pub(super) async fn read(
    db: &impl GenericClient,
    selected: &Selected,
    output: &mut [u8],
) -> Result<(), Error> {
    let uid = signed(selected.meta.uid);
    let score = i64::from(selected.meta.replication);
    let row = db.query_opt(
        "SELECT value FROM gnunet_rust_datastore_v1.rows WHERE uid = $1 AND digest = $2 AND replication = $3",
        &[&uid, &selected.digest.as_slice(), &score],
    ).await.map_err(|source| Error::database("read-value", source))?
        .ok_or_else(|| Error::new("read-value", Fault::Conflict).retire())?;
    let body: &[u8] = get(&row, "value")?;
    if body.len() != output.len() || Sha256::digest(body).as_slice() != selected.digest {
        return Err(Error::new("read-value-integrity", Fault::Malformed).retire());
    }
    output.copy_from_slice(body);
    Ok(())
}

pub(super) async fn decrement(db: &Transaction<'_>, row: &Selected) -> Result<(), Error> {
    let count = db
        .execute(
            "UPDATE gnunet_rust_datastore_v1.rows SET replication = replication - 1 \
         WHERE uid = $1 AND replication = $2 AND replication > 0",
            &[&signed(row.meta.uid), &i64::from(row.meta.replication)],
        )
        .await
        .map_err(|source| Error::database("decrement-replication", source))?;
    exactly(count, 1)
}

async fn duplicate(
    db: &Transaction<'_>,
    key: &[u8; 64],
    digest: &[u8; 32],
    value: &[u8],
) -> Result<Option<i64>, Error> {
    let row = db.query_opt(
        "SELECT uid FROM gnunet_rust_datastore_v1.rows WHERE key = $1 AND digest = $2 AND value = $3 \
         ORDER BY uid LIMIT 1",
        &[&key.as_slice(), &digest.as_slice(), &value],
    ).await.map_err(|source| Error::database("find-exact-value", source))?;
    row.as_ref().map(|row| get(row, "uid")).transpose()
}

pub(super) async fn put(
    db: &Transaction<'_>,
    put: Put<'_>,
    mut usage: Usage,
    limits: RowLimits,
    policy: PutPolicy,
) -> Result<(PutReport, Usage), Error> {
    let digest = Sha256::digest(put.value).into();
    let expiration = signed(put.expiration.as_micros());
    let priority = i64::from(put.priority);
    let replication = i64::from(put.replication);
    let inserted = if let Some(uid) = duplicate(db, put.key, &digest, put.value).await? {
        let count = db
            .execute(
                "UPDATE gnunet_rust_datastore_v1.rows SET \
                 priority = least(priority + $2, $5), replication = least(replication + $3, $5), \
                 expiration = greatest(expiration, $4) WHERE uid = $1",
                &[
                    &uid,
                    &priority,
                    &replication,
                    &expiration,
                    &i64::from(u32::MAX),
                ],
            )
            .await
            .map_err(|source| Error::database("merge", source))?;
        exactly(count, 1)?;
        false
    } else {
        let count = db.execute(
            "INSERT INTO gnunet_rust_datastore_v1.rows (key, digest, kind, priority, anonymity, \
                 replication, expiration, value) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[&put.key.as_slice(), &digest.as_slice(), &i64::from(put.kind), &priority,
              &i64::from(put.anonymity), &replication, &expiration, &put.value],
        ).await.map_err(|source| Error::database("insert", source))?;
        exactly(count, 1)?;
        usage.entries = usage
            .entries
            .checked_add(1)
            .ok_or_else(|| Error::new("put-usage", Fault::Overflow))?;
        usage.value_bytes = usage
            .value_bytes
            .checked_add(put.value.len() as u64)
            .ok_or_else(|| Error::new("put-usage", Fault::Overflow))?;
        true
    };
    let (maintenance, usage) = reclaim(
        db,
        usage,
        limits,
        MaintenancePolicy {
            now: policy.now,
            ceiling_bytes: policy.ceiling_bytes,
            target_bytes: policy.target_bytes,
            max_evictions: policy.max_evictions.min(limits.max_transaction_ops - 1),
        },
    )
    .await?;
    Ok((
        PutReport {
            inserted,
            maintenance,
        },
        usage,
    ))
}

pub(super) async fn remove(
    db: &Transaction<'_>,
    key: &[u8; 64],
    value: &[u8],
    mut usage: Usage,
) -> Result<(bool, Usage), Error> {
    let digest = Sha256::digest(value).into();
    let Some(uid) = duplicate(db, key, &digest, value).await? else {
        return Ok((false, usage));
    };
    let count = db
        .execute(
            "DELETE FROM gnunet_rust_datastore_v1.rows WHERE uid = $1",
            &[&uid],
        )
        .await
        .map_err(|source| Error::database("remove", source))?;
    exactly(count, 1)?;
    reclaim::subtract(&mut usage, value.len())?;
    Ok((true, usage))
}

pub(super) async fn clear(db: &Transaction<'_>) -> Result<(), Error> {
    // Keep the original sequence and never reissue an old GNUnet UID.
    db.batch_execute("TRUNCATE gnunet_rust_datastore_v1.rows CONTINUE IDENTITY")
        .await
        .map_err(|source| Error::database("clear", source))
}

pub(super) async fn reclaim(
    db: &Transaction<'_>,
    usage: Usage,
    limits: RowLimits,
    policy: MaintenancePolicy,
) -> Result<(Maintenance, Usage), Error> {
    reclaim::run(db, usage, limits, policy).await
}
