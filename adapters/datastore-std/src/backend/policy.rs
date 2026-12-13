//! Plan reclamation over committed expiry and retention order.
//!
//! The plan merges in at most one proposed row without changing either index.
//! The committed indexes change only when the enclosing transaction succeeds.

mod ordered;

use super::{Error, Index, Mutation, Stored, index::Published, rows::Rows};
use gnunet_datastore::backend::{
    ENTRY_OVERHEAD, Maintenance, MaintenancePolicy, Meta, Put, PutPolicy, PutReport,
};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{AbsoluteTime, datastore::MAX_VALUE_BYTES};
use ordered::{Change, Ordered};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Expiry {
    expires: u64,
    uid: u64,
}

impl Expiry {
    fn of(row: &Stored) -> Self {
        Self {
            expires: row.meta.expiration.as_micros(),
            uid: row.meta.uid,
        }
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Retention {
    priority: u32,
    expires: u64,
    uid: u64,
}

impl Retention {
    fn of(row: &Stored) -> Self {
        Self {
            priority: row.meta.priority,
            expires: row.meta.expiration.as_micros(),
            uid: row.meta.uid,
        }
    }
}

pub(super) struct Reclamation {
    expiry: Ordered<Expiry>,
    retention: Ordered<Retention>,
}

pub(super) struct PutPlan {
    row: Stored,
    deletes: Vec<u64>,
    pub(super) highwater: u64,
    pub(super) report: PutReport,
}

impl PutPlan {
    pub(super) fn mutation(&self) -> Mutation<'_> {
        Mutation::Batch {
            upsert: Some(&self.row),
            deletes: &self.deletes,
        }
    }
}

impl Reclamation {
    pub(super) fn new(rows: &Rows) -> Result<Self, Error> {
        Ok(Self {
            expiry: Ordered::from_keys(keys(rows, Expiry::of)?)?,
            retention: Ordered::from_keys(keys(rows, Retention::of)?)?,
        })
    }

    pub(super) fn put<E: From<Error>>(
        &self,
        index: &Index,
        max_records: usize,
        max_transaction_ops: usize,
        value: Put<'_>,
        policy: PutPolicy,
        matches: impl FnMut(&Stored) -> Result<bool, E>,
    ) -> Result<PutPlan, E> {
        if value.value.len() > MAX_VALUE_BYTES || policy.target_bytes > policy.ceiling_bytes {
            return Err(Error::protocol("put-policy", ProtocolError::InvalidInput).into());
        }
        let len = value.value.len();
        let digest = Sha256::digest(value.value).into();
        let old = index.duplicate_with_digest(value.key, len, &digest, matches)?;
        let inserted = old.is_none();
        let (row, highwater) = if let Some(mut row) = old {
            row.meta.priority = row.meta.priority.saturating_add(value.priority);
            row.meta.replication = row.meta.replication.saturating_add(value.replication);
            row.meta.expiration = row.meta.expiration.max(value.expiration);
            (row, index.highwater)
        } else {
            let uid = index
                .highwater
                .checked_add(1)
                .ok_or_else(|| Error::protocol("uid-exhausted", ProtocolError::Overflow))?;
            (
                Stored {
                    meta: Meta {
                        uid,
                        key: *value.key,
                        kind: value.kind,
                        priority: value.priority,
                        anonymity: value.anonymity,
                        replication: value.replication,
                        expiration: value.expiration,
                    },
                    len: len as u64,
                    digest,
                },
                uid,
            )
        };
        let (mut deletes, maintenance) = self.plan(
            index,
            Some(&row),
            max_records,
            MaintenancePolicy {
                now: policy.now,
                ceiling_bytes: policy.ceiling_bytes,
                target_bytes: policy.target_bytes,
                max_evictions: policy
                    .max_evictions
                    .min(max_transaction_ops.saturating_sub(1)),
            },
        )?;
        deletes.sort_unstable();
        Ok(PutPlan {
            row,
            deletes,
            highwater,
            report: PutReport {
                inserted,
                maintenance,
            },
        })
    }

    pub(super) fn maintenance(
        &self,
        index: &Index,
        max_records: usize,
        max_transaction_ops: usize,
        mut policy: MaintenancePolicy,
    ) -> Result<(Vec<u64>, Maintenance), Error> {
        policy.max_evictions = policy.max_evictions.min(max_transaction_ops);
        let (mut deletes, maintenance) = self.plan(index, None, max_records, policy)?;
        deletes.sort_unstable();
        Ok((deletes, maintenance))
    }

    /// Reserve both order changes while the row directory is still committed.
    /// Dropping this owner without publishing an event leaves the order intact.
    pub(super) fn prepare(
        &mut self,
        rows: &Rows,
        candidate: Option<&Stored>,
    ) -> Result<Pending<'_>, Error> {
        let (expiry, retention) = if let Some(row) = candidate {
            let old = rows.get(row.meta.uid);
            (
                self.expiry.prepare(old.map(Expiry::of), Expiry::of(row))?,
                self.retention
                    .prepare(old.map(Retention::of), Retention::of(row))?,
            )
        } else {
            (None, None)
        };
        Ok(Pending {
            orders: self,
            expiry,
            retention,
        })
    }

    pub(super) fn plan(
        &self,
        index: &Index,
        candidate: Option<&Stored>,
        max_records: usize,
        policy: MaintenancePolicy,
    ) -> Result<(Vec<u64>, Maintenance), Error> {
        if policy.target_bytes > policy.ceiling_bytes {
            return Err(refuse(
                "reclamation-policy-target",
                ProtocolError::InvalidInput,
            ));
        }

        let rows = index.rows();
        let view = Projected { rows, candidate };
        let mut usage = index.usage;
        if let Some(row) = candidate
            && rows.get(row.meta.uid).is_none()
        {
            usage.entries = usage.entries.checked_add(1).ok_or_else(overflow)?;
            usage.value_bytes = usage
                .value_bytes
                .checked_add(row.len)
                .ok_or_else(overflow)?;
        }
        let initial_bytes = usage
            .charged()
            .map_err(|cause| refuse("reclamation-usage", cause))?;
        let now = policy.now.as_micros();
        if candidate.is_none()
            && rows.len() <= policy.max_evictions
            && self
                .expiry
                .iter()
                .next_back()
                .is_some_and(|key| key.expires <= now)
        {
            return Ok((
                keys(rows, |row| row.meta.uid)?,
                Maintenance {
                    removed_entries: usage.entries,
                    removed_bytes: initial_bytes,
                    min_expiration: Some(policy.now),
                    more: false,
                },
            ));
        }
        let mut plan = Plan {
            bytes: initial_bytes,
            entries: usage.entries,
            deleted: Vec::new(),
            min_expiration: None,
        };

        let max_records = u64::try_from(max_records).unwrap_or(u64::MAX);
        let mut expiry =
            projected(self.expiry.iter(), candidate.map(Expiry::of), |key| key.uid).peekable();
        while plan.deleted.len() < policy.max_evictions {
            let Some(key) = expiry.next_if(|key| key.expires <= now) else {
                break;
            };
            plan.remove(view.row(key.uid)?, policy.now)?;
        }
        let more_expired = expiry.peek().is_some_and(|key| key.expires <= now);

        if plan.deleted.len() < policy.max_evictions
            && plan.exceeds(policy.target_bytes, max_records)
        {
            // Reaching this pass means all expired records are already chosen.
            // Skip their compact keys without fetching or charging them again.
            let retention = projected(self.retention.iter(), candidate.map(Retention::of), |key| {
                key.uid
            });
            for key in retention.filter(|key| key.expires > now) {
                plan.remove(view.row(key.uid)?, policy.now)?;
                if plan.deleted.len() == policy.max_evictions
                    || !plan.exceeds(policy.target_bytes, max_records)
                {
                    break;
                }
            }
        }
        if plan.exceeds(policy.ceiling_bytes, max_records) {
            return Err(refuse("reclamation-hard-ceiling", ProtocolError::Capacity));
        }
        Ok((
            plan.deleted,
            Maintenance {
                removed_entries: usage.entries - plan.entries,
                removed_bytes: initial_bytes - plan.bytes,
                min_expiration: plan.min_expiration,
                more: more_expired || plan.bytes > policy.target_bytes,
            },
        ))
    }
}

pub(super) struct Pending<'orders> {
    orders: &'orders mut Reclamation,
    expiry: Option<Change<Expiry>>,
    retention: Option<Change<Retention>>,
}

impl Pending<'_> {
    pub(super) fn publish(&mut self, event: Published<'_>) {
        match event {
            Published::Clear => {
                self.orders.expiry = Ordered::empty();
                self.orders.retention = Ordered::empty();
            }
            Published::Upsert => {
                if let Some(expiry) = self.expiry.take() {
                    self.orders.expiry.publish(expiry);
                }
                if let Some(retention) = self.retention.take() {
                    self.orders.retention.publish(retention);
                }
            }
            Published::Remove(row) => {
                self.orders.expiry.remove(Expiry::of(row));
                self.orders.retention.remove(Retention::of(row));
            }
        }
    }
}

struct Projected<'rows> {
    rows: &'rows Rows,
    candidate: Option<&'rows Stored>,
}

impl<'rows> Projected<'rows> {
    fn row(&self, uid: u64) -> Result<&'rows Stored, Error> {
        self.candidate
            .filter(|row| row.meta.uid == uid)
            .or_else(|| self.rows.get(uid))
            .ok_or_else(|| refuse("reclamation-row", ProtocolError::Conflict))
    }
}

fn projected<'order, K: Ord + Copy + 'order>(
    entries: impl Iterator<Item = K> + 'order,
    proposed: Option<K>,
    uid: impl Fn(&K) -> u64 + 'order,
) -> impl Iterator<Item = K> + 'order {
    let replaced = proposed.as_ref().map(&uid);
    let mut live = entries
        .filter(move |key| replaced != Some(uid(key)))
        .peekable();
    let mut proposed = proposed;
    std::iter::from_fn(move || {
        if proposed
            .as_ref()
            .is_some_and(|key| live.peek().is_none_or(|first| key < first))
        {
            proposed.take()
        } else {
            live.next()
        }
    })
}

struct Plan {
    bytes: u64,
    entries: u64,
    deleted: Vec<u64>,
    min_expiration: Option<AbsoluteTime>,
}

impl Plan {
    fn exceeds(&self, bytes: u64, entries: u64) -> bool {
        self.bytes > bytes || self.entries > entries
    }

    fn remove(&mut self, row: &Stored, now: AbsoluteTime) -> Result<(), Error> {
        let charge = row.len.checked_add(ENTRY_OVERHEAD).ok_or_else(overflow)?;
        self.bytes = self.bytes.checked_sub(charge).ok_or_else(accounting)?;
        self.entries = self.entries.checked_sub(1).ok_or_else(accounting)?;
        self.deleted
            .try_reserve(1)
            .map_err(|_| refuse("reclamation-selection-allocation", ProtocolError::Capacity))?;
        self.deleted.push(row.meta.uid);
        self.min_expiration = Some(if row.meta.expiration <= now {
            now
        } else if row.meta.priority > 0 {
            AbsoluteTime::NEVER
        } else {
            row.meta.expiration
        });
        Ok(())
    }
}

fn keys<K>(rows: &Rows, key: impl Fn(&Stored) -> K) -> Result<Vec<K>, Error> {
    let mut keys = Vec::new();
    keys.try_reserve_exact(rows.len())
        .map_err(|_| refuse("reclamation-initial-keys", ProtocolError::Capacity))?;
    keys.extend(rows.iter().map(key));
    Ok(keys)
}

fn refuse(stage: &'static str, cause: ProtocolError) -> Error {
    Error::protocol(stage, cause)
}

fn accounting() -> Error {
    refuse("reclamation-accounting", ProtocolError::Conflict)
}

fn overflow() -> Error {
    refuse("reclamation-accounting", ProtocolError::Overflow)
}
