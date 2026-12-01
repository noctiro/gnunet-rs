//! Append-only metric slots and their sorted name index.

use super::{Row, Selector, Statistics};
use gnunet_types::Error;

pub(super) struct VacantName {
    position: Option<usize>,
    subsystem_order: Option<u64>,
}

pub(super) struct PreparedRow<const N: usize> {
    pub(super) row: Row<N>,
    position: Option<usize>,
}

impl<const N: usize> PreparedRow<N> {
    pub(super) const fn index(&self) -> usize {
        self.row.uid as usize
    }
}

impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    fn name_search(&self, names: &[u32], selector: Selector<'_>) -> Result<usize, usize> {
        let target = (selector.subsystem, selector.name);
        names.binary_search_by(|&id| {
            self.rows[id as usize]
                .as_ref()
                .map(|row| {
                    let name = row.selector();
                    (name.subsystem, name.name)
                })
                .cmp(&Some(target))
        })
    }

    pub(super) fn find_row(&self, selector: Selector<'_>) -> Result<usize, VacantName> {
        if self.allocated {
            let names = &self.name_index[..self.row_count];
            return self
                .name_search(names, selector)
                .map(|found| names[found] as usize)
                .map_err(|position| {
                    // All members of a subsystem are adjacent in the name index.
                    let subsystem_order = [position.checked_sub(1), Some(position)]
                        .into_iter()
                        .flatten()
                        .filter_map(|at| names.get(at))
                        .filter_map(|&id| self.rows[id as usize].as_ref())
                        .find(|row| row.selector().subsystem == selector.subsystem)
                        .map(|row| row.subsystem_order);
                    VacantName {
                        position: Some(position),
                        subsystem_order,
                    }
                });
        }

        let mut subsystem_order = None;
        for (index, row) in self.rows[..self.row_count].iter().enumerate() {
            if let Some(row) = row {
                let name = row.selector();
                if name.subsystem == selector.subsystem {
                    if name.name == selector.name {
                        return Ok(index);
                    }
                    subsystem_order = Some(row.subsystem_order);
                }
            }
        }
        Err(VacantName {
            position: None,
            subsystem_order,
        })
    }

    pub(super) fn prepare_new_row(
        &self,
        selector: Selector<'_>,
        order: u64,
        vacant: VacantName,
    ) -> Result<PreparedRow<N>, Error> {
        if self.row_count >= self.limits.max_rows {
            return Err(Error::Capacity);
        }
        // Rows are never removed: the next slot is also the next stable UID.
        let uid = u32::try_from(self.row_count).map_err(|_| Error::Overflow)?;
        if uid >= crate::PERSIST_BIT {
            return Err(Error::Overflow);
        }
        Ok(PreparedRow {
            row: Row::new(
                selector,
                order,
                vacant.subsystem_order.unwrap_or(order),
                uid,
                self.allocated,
            )?,
            position: vacant.position,
        })
    }

    pub(super) fn install_row(&mut self, row: PreparedRow<N>) {
        let index = row.index();
        if let Some(at) = row.position {
            self.name_index.copy_within(at..index, at + 1);
            self.name_index[at] = row.row.uid;
        }
        self.rows[index] = Some(row.row);
        self.row_count += 1;
    }

    #[cfg(feature = "alloc")]
    fn indexed_matches(&self, selector: Selector<'_>) -> Option<&[u32]> {
        if !self.allocated || selector.subsystem.is_empty() {
            return None;
        }
        let names = &self.name_index[..self.row_count];
        if !selector.name.is_empty() {
            return Some(
                self.name_search(names, selector)
                    .map_or(&[], |found| &names[found..=found]),
            );
        }
        let subsystem_at = |id: u32| {
            self.rows[id as usize]
                .as_ref()
                .map(|row| row.selector().subsystem)
        };
        let target = Some(selector.subsystem);
        let start = names.partition_point(|&id| subsystem_at(id) < target);
        let count = names[start..].partition_point(|&id| subsystem_at(id) == target);
        Some(&names[start..start + count])
    }

    #[cfg(feature = "alloc")]
    pub(super) fn matching_rows<'a>(
        &'a self,
        selector: Selector<'a>,
    ) -> (usize, impl Iterator<Item = &'a Row<N>> + 'a) {
        let indexed = self.indexed_matches(selector);
        let candidates = indexed.map_or(self.row_count, <[u32]>::len);
        let filtered =
            indexed.is_none() && !(selector.subsystem.is_empty() && selector.name.is_empty());
        let matching = (0..candidates).filter_map(move |position| {
            let index = indexed.map_or(position, |names| names[position] as usize);
            let row = self.rows[index].as_ref()?;
            if filtered {
                let name = row.selector();
                if (!selector.subsystem.is_empty() && name.subsystem != selector.subsystem)
                    || (!selector.name.is_empty() && name.name != selector.name)
                {
                    return None;
                }
            }
            Some(row)
        });
        // The index and the append-only prefix contain only live rows.
        let count = if filtered {
            matching.clone().count()
        } else {
            candidates
        };
        (count, matching)
    }
}
