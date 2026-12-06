//! Reusable exact membership for primary types in a single opened block.

use super::primary;
use alloc::vec::Vec;
use gnunet_gnsrecord::{RecordSet, RecordType};
use gnunet_types::Error;
use zeroize::Zeroize;

/// Resolver-owned space for record selection. It holds only type numbers,
/// grows lazily, and keeps capacity between selections.
#[derive(Debug, Default)]
pub struct SelectionScratch {
    keys: Vec<u32>,
    indexed: bool,
}

impl SelectionScratch {
    pub(super) fn with<T>(&mut self, visit: impl FnOnce(&mut Self) -> T) -> T {
        let scope = Scope(self);
        visit(scope.0)
    }

    pub(super) fn contains(
        &mut self,
        records: RecordSet<'_>,
        now: u64,
        kind: RecordType,
    ) -> Result<bool, Error> {
        if !self.indexed {
            self.reset();
            let keys = &mut self.keys;
            // Record framing has already bounded this reservation.
            keys.try_reserve_exact(records.len())
                .map_err(|_| Error::Capacity)?;
            for record in records.iter() {
                let record = record?;
                if primary(record, now) {
                    keys.push(record.record_type.value());
                }
            }
            keys.sort_unstable();
            self.indexed = true;
        }
        Ok(self.keys.binary_search(&kind.value()).is_ok())
    }

    fn reset(&mut self) {
        self.keys.as_mut_slice().zeroize();
        self.keys.clear();
        self.indexed = false;
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.keys.capacity()
    }
}

struct Scope<'a>(&'a mut SelectionScratch);

impl Drop for Scope<'_> {
    fn drop(&mut self) {
        self.0.reset();
    }
}
