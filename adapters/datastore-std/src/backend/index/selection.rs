//! One read from the live UID directory and its exact-key index.

use super::{Error, Index, Stored};
use gnunet_datastore::backend::Selection;
use gnunet_types::Error as ProtocolError;

#[derive(Clone, Copy)]
enum Order {
    Cursor(u64),
    Random(u64),
}

impl Order {
    fn first_uid(self) -> u64 {
        match self {
            Self::Cursor(uid) => uid,
            Self::Random(_) => 0,
        }
    }

    fn pick<I: Iterator + Clone>(self, mut values: I) -> Option<I::Item> {
        match self {
            Self::Cursor(_) => values.next(),
            Self::Random(bits) => {
                let (lower, upper) = values.size_hint();
                let count = if upper == Some(lower) {
                    lower
                } else {
                    values.clone().count()
                };
                values.nth(rank(bits, count))
            }
        }
    }
}

impl Index {
    pub(in crate::backend) fn select(
        &self,
        selection: Selection<'_>,
        bits: u64,
    ) -> Result<Option<Stored>, Error> {
        Ok(match selection {
            Selection::Get {
                key,
                kind,
                next_uid,
                random,
            } => {
                let order = if random {
                    Order::Random(bits)
                } else {
                    Order::Cursor(next_uid)
                };
                self.get(key, kind, order)
            }
            Selection::ZeroAnonymity { kind: 0, .. } => {
                return Err(Error::protocol(
                    "zero-anonymity-type",
                    ProtocolError::InvalidInput,
                ));
            }
            Selection::ZeroAnonymity { kind, next_uid } => self
                .rows
                .at_or_after(next_uid)
                .find(|row| row.meta.kind == kind && row.meta.anonymity == 0)
                .copied(),
            Selection::Replication => self
                .rows
                .highest_replication(|count| rank(bits, count))
                .copied(),
        })
    }

    fn get(&self, key: Option<&[u8; 64]>, kind: u32, order: Order) -> Option<Stored> {
        let selected_kind = |row: &Stored| kind == 0 || row.meta.kind == kind;
        if let Some(key) = key {
            let bucket = self.keys.candidates(key)?;
            let uids = bucket.uids();
            let uids = &uids[uids.partition_point(|uid| *uid < order.first_uid())..];
            if uids.is_empty() {
                return None;
            }
            let matches = |row: &Stored| row.meta.key == *key && selected_kind(row);
            if (kind == 0 && bucket.uniform()) || uids.len() == 1 {
                return self
                    .rows
                    .get(*order.pick(uids.iter())?)
                    .filter(|row| matches(row))
                    .copied();
            }
            let rows = self.rows.at_or_after(order.first_uid());
            // A dense bucket is cheaper to filter in UID order than to
            // resolve each member with a separate binary search.
            let lookup_cost = self.rows.len().ilog2() as usize + 1;
            if uids.len().saturating_mul(lookup_cost) > rows.len() {
                return order.pick(rows.filter(|row| matches(row))).copied();
            }
            return order
                .pick(
                    uids.iter()
                        .filter_map(|uid| self.rows.get(*uid))
                        .filter(|row| matches(row)),
                )
                .copied();
        }

        if kind == 0 {
            match order {
                Order::Cursor(uid) => self.rows.at_or_after(uid).next(),
                Order::Random(bits) => self.rows.by_rank(rank(bits, self.rows.len())),
            }
            .copied()
        } else {
            order
                .pick(
                    self.rows
                        .at_or_after(order.first_uid())
                        .filter(|row| selected_kind(row)),
                )
                .copied()
        }
    }
}

fn rank(random: u64, count: usize) -> usize {
    ((u128::from(random) * count as u128) >> 64) as usize
}

#[cfg(test)]
mod tests;
