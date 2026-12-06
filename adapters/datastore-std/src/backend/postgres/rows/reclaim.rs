//! Reclaim compact index rows inside the surrounding SQL transaction.

use super::{Error, Fault, RowLimits, exactly, field_u32, get, signed, size, unsigned};
use gnunet_datastore::backend::{Maintenance, MaintenancePolicy, Usage};
use gnunet_wire::official::AbsoluteTime;
use tokio_postgres::Transaction;

// Bound each SQL response independently of the permitted transaction work.
const PAGE_ROWS: usize = 128;

pub(super) fn subtract(usage: &mut Usage, bytes: usize) -> Result<(), Error> {
    usage.entries = usage.entries.checked_sub(1).ok_or_else(accounting)?;
    usage.value_bytes = usage
        .value_bytes
        .checked_sub(bytes as u64)
        .ok_or_else(accounting)?;
    Ok(())
}

fn accounting() -> Error {
    Error::new("usage-accounting", Fault::Conflict).retire()
}

struct Plan {
    initial: Usage,
    usage: Usage,
    now: AbsoluteTime,
    max_records: u64,
    target_bytes: u64,
    max_evictions: usize,
    evictions: usize,
    last_hint: Option<AbsoluteTime>,
}

impl Plan {
    fn remaining(&self) -> usize {
        self.max_evictions - self.evictions
    }

    fn exceeds(&self, ceiling: u64) -> Result<bool, Error> {
        let bytes = self
            .usage
            .charged()
            .map_err(|source| Error::new("reclamation-usage", source))?;
        Ok(bytes > ceiling || self.usage.entries > self.max_records)
    }

    async fn evict(&mut self, db: &Transaction<'_>, order: Order) -> Result<(), Error> {
        let before = signed(self.now.as_micros());
        while self.remaining() != 0 {
            if matches!(order, Order::Retention) && !self.exceeds(self.target_bytes)? {
                break;
            }
            let limit = self.remaining().min(PAGE_ROWS);
            let rows = db
                .query(order.query(), &[&before, &(limit as i64)])
                .await
                .map_err(|source| Error::database("eviction-select", source))?;
            let mut ids = [0; PAGE_ROWS];
            let mut used = 0;
            for row in &rows {
                let Some(id) = ids.get_mut(used) else {
                    return Err(Error::new("eviction-page", Fault::Conflict).retire());
                };
                *id = get(row, "uid")?;
                subtract(&mut self.usage, size(row)?)?;
                let expiration = AbsoluteTime::from_micros(unsigned(get(row, "expiration")?));
                self.last_hint = Some(if expiration <= self.now {
                    self.now
                } else if field_u32(row, "priority")? != 0 {
                    AbsoluteTime::NEVER
                } else {
                    expiration
                });
                used += 1;
                if matches!(order, Order::Retention) && !self.exceeds(self.target_bytes)? {
                    break;
                }
            }
            if used != 0 {
                let count = db
                    .execute(
                        "DELETE FROM gnunet_rust_datastore_v1.rows WHERE uid = ANY($1)",
                        &[&&ids[..used]],
                    )
                    .await
                    .map_err(|source| Error::database("eviction-delete", source))?;
                exactly(count, used as u64)?;
                self.evictions += used;
            }
            if rows.len() < limit {
                break;
            }
        }
        Ok(())
    }
}

enum Order {
    Expiry,
    Retention,
}

impl Order {
    fn query(&self) -> &'static str {
        match self {
            Self::Expiry => {
                "SELECT uid, priority, expiration, value_bytes FROM gnunet_rust_datastore_v1.rows \
                 WHERE expiration <= $1 ORDER BY expiration, uid LIMIT $2"
            }
            Self::Retention => {
                "SELECT uid, priority, expiration, value_bytes FROM gnunet_rust_datastore_v1.rows \
                 WHERE expiration > $1 ORDER BY priority, expiration, uid LIMIT $2"
            }
        }
    }
}

pub(super) async fn run(
    db: &Transaction<'_>,
    usage: Usage,
    limits: RowLimits,
    policy: MaintenancePolicy,
) -> Result<(Maintenance, Usage), Error> {
    if policy.target_bytes > policy.ceiling_bytes {
        return Err(Error::new("reclamation-policy", Fault::InvalidInput));
    }
    let mut plan = Plan {
        initial: usage,
        usage,
        now: policy.now,
        max_records: limits.max_records as u64,
        target_bytes: policy.target_bytes,
        max_evictions: policy.max_evictions.min(limits.max_transaction_ops),
        evictions: 0,
        last_hint: None,
    };
    plan.evict(db, Order::Expiry).await?;
    let more_expired = if plan.remaining() == 0 {
        let row = db.query_one(
            "SELECT EXISTS (SELECT 1 FROM gnunet_rust_datastore_v1.rows WHERE expiration <= $1) AS expired",
            &[&signed(policy.now.as_micros())],
        ).await.map_err(|source| Error::database("expired-remaining", source))?;
        get::<bool>(&row, "expired")?
    } else {
        plan.evict(db, Order::Retention).await?;
        false
    };
    if plan.exceeds(policy.ceiling_bytes)? {
        return Err(Error::new("reclamation-hard-ceiling", Fault::Capacity));
    }
    let final_bytes = plan
        .usage
        .charged()
        .map_err(|source| Error::new("reclamation-usage", source))?;
    let initial_bytes = plan
        .initial
        .charged()
        .map_err(|source| Error::new("reclamation-usage", source))?;
    let result = Maintenance {
        removed_entries: plan.initial.entries - plan.usage.entries,
        removed_bytes: initial_bytes
            .checked_sub(final_bytes)
            .ok_or_else(accounting)?,
        min_expiration: plan.last_hint,
        more: more_expired || final_bytes > policy.target_bytes,
    };
    Ok((result, plan.usage))
}
