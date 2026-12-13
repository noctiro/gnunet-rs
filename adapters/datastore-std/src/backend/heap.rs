//! Volatile DATASTORE bodies with the common metadata and reclamation indexes.

use super::{Error, Index, Mutation, RowLimits, Stored, index::Published, policy::Reclamation};
use gnunet_datastore::backend::{
    Backend, Lifecycle, Maintenance, MaintenancePolicy, Meta, Put, PutPolicy, PutReport,
    SelectedValue, Selection, Usage,
};
use gnunet_types::Error as ProtocolError;
use std::{collections::HashMap, fmt};

/// A DATASTORE with no filesystem or other external storage.
pub struct Heap {
    limits: RowLimits,
    index: Index,
    reclamation: Reclamation,
    values: HashMap<u64, Vec<u8>>,
}

impl fmt::Debug for Heap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heap")
            .field("limits", &self.limits)
            .field("usage", &self.index.usage)
            .finish_non_exhaustive()
    }
}

impl Heap {
    /// Start with an empty dataset and allocate bodies only as PUTs arrive.
    ///
    /// # Errors
    /// Rejects zero resource limits.
    pub fn new(limits: RowLimits) -> Result<Self, Error> {
        if limits.max_records == 0 || limits.max_transaction_ops == 0 {
            return Err(Error::protocol("heap-limits", ProtocolError::InvalidInput));
        }
        let index = Index::empty();
        Ok(Self {
            limits,
            reclamation: Reclamation::new(index.rows())?,
            index,
            values: HashMap::new(),
        })
    }

    fn value(&self, row: &Stored) -> Result<&[u8], Error> {
        self.values
            .get(&row.meta.uid)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::protocol("heap-value", ProtocolError::Conflict))
    }

    fn commit(
        &mut self,
        mutation: Mutation<'_>,
        highwater: u64,
        new_value: Option<&[u8]>,
    ) -> Result<(), Error> {
        if mutation.operation_count() == 0 {
            return Ok(());
        }
        let change = self
            .index
            .validate(mutation, highwater, self.limits.max_transaction_ops)?;
        let mut pending = match (change.new_row(), new_value) {
            (None, None) => None,
            (Some(row), Some(value)) if row.len == value.len() as u64 => {
                self.values.try_reserve(1).map_err(|_| allocation())?;
                let mut body = Vec::new();
                body.try_reserve_exact(value.len())
                    .map_err(|_| allocation())?;
                body.extend_from_slice(value);
                Some((row.meta.uid, body))
            }
            _ => {
                return Err(Error::protocol(
                    "heap-transaction",
                    ProtocolError::InvalidInput,
                ));
            }
        };
        let mut orders = self
            .reclamation
            .prepare(self.index.rows(), change.upsert())?;
        let values = &mut self.values;
        let trim = change.prepare_trim(values.len(), values);
        self.index.transact(
            change,
            0,
            self.limits.max_records,
            |event| {
                match event {
                    Published::Clear => *values = HashMap::new(),
                    Published::Upsert => {
                        if let Some((uid, value)) = pending.take() {
                            values.insert(uid, value);
                        }
                    }
                    Published::Remove(row) => {
                        values.remove(&row.meta.uid);
                    }
                }
                orders.publish(event);
            },
            || Ok(()),
        )?;
        trim.publish(values);
        Ok(())
    }
}

fn allocation() -> Error {
    Error::protocol("heap-value-allocation", ProtocolError::Capacity)
}

impl Lifecycle for Heap {
    type Error = Error;

    fn usage(&self) -> Usage {
        self.index.usage
    }

    fn maintain(&mut self, policy: MaintenancePolicy) -> Result<Maintenance, Error> {
        let (deleted, maintenance) = self.reclamation.maintenance(
            &self.index,
            self.limits.max_records,
            self.limits.max_transaction_ops,
            policy,
        )?;
        self.commit(Mutation::delete(&deleted), self.index.highwater, None)?;
        Ok(maintenance)
    }

    fn drop_all(&mut self) -> Result<(), Error> {
        self.commit(Mutation::Clear, self.index.highwater, None)
    }
}

/// One selected volatile value, borrowing the heap until it is read or dropped.
#[derive(Debug)]
pub struct HeapSelected<'heap> {
    heap: &'heap mut Heap,
    row: Stored,
    value_bytes: usize,
    decrement: bool,
}

impl SelectedValue for HeapSelected<'_> {
    type Error = Error;

    fn metadata(&self) -> Meta {
        self.row.meta
    }

    fn value_bytes(&self) -> usize {
        self.value_bytes
    }

    fn read(self, output: &mut [u8]) -> Result<(), Error> {
        if output.len() != self.value_bytes {
            return Err(Error::protocol(
                "heap-read-length",
                ProtocolError::InvalidInput,
            ));
        }
        output.copy_from_slice(self.heap.value(&self.row)?);
        if self.decrement {
            let mut row = self.row;
            row.meta.replication -= 1;
            self.heap
                .commit(Mutation::upsert(&row), self.heap.index.highwater, None)?;
        }
        Ok(())
    }
}

impl Backend for Heap {
    type Selected<'heap> = HeapSelected<'heap>;

    fn put(&mut self, value: Put<'_>, policy: PutPolicy) -> Result<PutReport, Error> {
        let plan = self.reclamation.put(
            &self.index,
            self.limits.max_records,
            self.limits.max_transaction_ops,
            value,
            policy,
            |row| self.value(row).map(|body| body == value.value),
        )?;
        self.commit(
            plan.mutation(),
            plan.highwater,
            plan.report.inserted.then_some(value.value),
        )?;
        Ok(plan.report)
    }

    fn select(
        &mut self,
        selection: Selection<'_>,
        random: u64,
    ) -> Result<Option<Self::Selected<'_>>, Error> {
        let Some(row) = self.index.select(selection, random)? else {
            return Ok(None);
        };
        let value_bytes = row.value_bytes()?;
        Ok(Some(HeapSelected {
            heap: self,
            row,
            value_bytes,
            decrement: matches!(selection, Selection::Replication) && row.meta.replication > 0,
        }))
    }

    fn remove(&mut self, key: &[u8; 64], value: &[u8]) -> Result<bool, Error> {
        let Some(row) = self
            .index
            .duplicate(key, value, |row| self.value(row).map(|body| body == value))?
        else {
            return Ok(false);
        };
        self.commit(
            Mutation::delete(&[row.meta.uid]),
            self.index.highwater,
            None,
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_datastore::backend::{BackendError, Failure};
    use gnunet_wire::official::AbsoluteTime;

    #[test]
    fn bounded_rows_expire_and_failed_reads_do_not_spend_replication()
    -> Result<(), Box<dyn std::error::Error>> {
        let limits = RowLimits {
            max_records: 1,
            max_transaction_ops: 2,
        };
        let mut heap = Heap::new(limits)?;
        let put = Put {
            key: &[1; 64],
            kind: 7,
            priority: 2,
            anonymity: 0,
            replication: 1,
            expiration: AbsoluteTime::from_micros(10),
            value: b"one",
        };
        let policy = PutPolicy {
            ceiling_bytes: 1024,
            target_bytes: 1024,
            now: AbsoluteTime::from_micros(1),
            max_evictions: 0,
            random: 0,
        };
        assert!(heap.put(put, policy)?.inserted);
        assert!(
            !heap
                .put(
                    Put {
                        kind: 99,
                        priority: 5,
                        anonymity: 4,
                        ..put
                    },
                    policy
                )?
                .inserted
        );
        assert!(matches!(
            heap.put(
                Put {
                    key: &[2; 64],
                    ..put
                },
                policy
            ),
            Err(error) if error.certainty() == Failure::BeforeCommit
        ));
        assert_eq!(
            heap.usage(),
            Usage {
                entries: 1,
                value_bytes: 3
            }
        );

        let select = |heap: &mut Heap, output: &mut [u8]| -> Result<Meta, Error> {
            let pick = heap
                .select(Selection::Replication, 0)?
                .ok_or_else(|| Error::protocol("test-missing", ProtocolError::Conflict))?;
            let meta = pick.metadata();
            pick.read(output)?;
            Ok(meta)
        };
        assert!(matches!(select(&mut heap, &mut [0; 2]),
            Err(error) if error.certainty() == Failure::BeforeCommit));
        let mut body = [0; 3];
        let first = select(&mut heap, &mut body)?;
        assert_eq!(
            (
                first.kind,
                first.priority,
                first.anonymity,
                first.replication
            ),
            (7, 7, 0, 2)
        );
        assert_eq!(&body, b"one");
        assert_eq!(select(&mut heap, &mut body)?.replication, 1);

        let replace = heap.put(
            Put {
                key: &[2; 64],
                expiration: AbsoluteTime::NEVER,
                value: b"two",
                ..put
            },
            PutPolicy {
                now: put.expiration,
                max_evictions: 1,
                ..policy
            },
        )?;
        assert_eq!(replace.maintenance.removed_entries, 1);
        assert!(!heap.remove(put.key, put.value)?);
        assert!(select(&mut heap, &mut body)?.uid > first.uid);
        assert_eq!(&body, b"two");
        heap.drop_all()?;
        assert_eq!(heap.usage(), Usage::default());
        assert_eq!(Heap::new(limits)?.usage(), Usage::default());
        Ok(())
    }
}
