//! Private indexes over an immutable image in durable row-serial order.

mod order;

use super::{Row, Shared, SharedBytes, Zone};
use crate::SecretKeyView;
use alloc::vec::Vec;
use core::{cmp::Ordering, mem::size_of, num::NonZeroU32, ops::Range};
use gnunet_types::Error;
use order::Order;

#[repr(transparent)]
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct RowIndex(NonZeroU32);

impl RowIndex {
    pub(super) fn new(index: usize) -> Result<Self, Error> {
        let index = u32::try_from(index).map_err(|_| Error::Capacity)?;
        let encoded = index.checked_add(1).ok_or(Error::Capacity)?;
        Ok(Self(NonZeroU32::new(encoded).ok_or(Error::Conflict)?))
    }

    pub(super) const fn get(self) -> usize {
        // All positions originate from an in-memory row slice.
        (self.0.get() - 1) as usize
    }
}

/// Mapping for a replaced or removed position in the original image. If a
/// replacement survives, it stays at the same place in label order.
pub(super) struct Relocation {
    pub(super) before: RowIndex,
    pub(super) after: Option<RowIndex>,
}

pub(super) struct ImageRows {
    rows: Vec<Row>,
    directory: Shared<Directory>,
}

impl ImageRows {
    pub(super) fn recover(rows: Vec<Row>, zones: usize) -> Result<Self, Error> {
        let mut order = Order::new(rows.len(), zones > 1)?;
        for index in 0..rows.len() {
            order.push(index)?;
        }
        order.sort_labels(|left, right| compare(&rows, left, right));
        if (1..rows.len()).any(|at| compare(&rows, order.at(at - 1), order.at(at)).is_eq()) {
            return Err(Error::Conflict);
        }
        let directory = Shared::new(Directory::new(&rows, order, zones)?);
        Ok(Self { rows, directory })
    }

    pub(super) fn replaced(
        &self,
        rows: Vec<Row>,
        relocations: &[Relocation],
        mut added: Vec<RowIndex>,
        zones: usize,
    ) -> Result<Self, Error> {
        if relocations.is_empty() && added.is_empty() {
            return Ok(Self {
                rows,
                directory: self.directory.clone(),
            });
        }
        added.sort_unstable_by(|&left, &right| compare(&rows, left.get(), right.get()));
        let mut order = Order::new(rows.len(), zones > 1)?;
        let mut new = added.into_iter().peekable();
        for at in 0..self.rows.len() {
            let old = self.directory.order.at(at);
            let index = match relocations.binary_search_by_key(&old, |row| row.before.get()) {
                Ok(at) => match relocations[at].after {
                    Some(index) => index.get(),
                    None => continue,
                },
                Err(prior) => old.checked_sub(prior).ok_or(Error::Conflict)?,
            };
            while new
                .peek()
                .is_some_and(|&added| compare(&rows, added.get(), index).is_lt())
            {
                order.push(new.next().ok_or(Error::Conflict)?.get())?;
            }
            order.push(index)?;
        }
        for row in new {
            order.push(row.get())?;
        }
        if order.len() != rows.len() {
            return Err(Error::Conflict);
        }
        let directory = Shared::new(Directory::new(&rows, order, zones)?);
        Ok(Self { rows, directory })
    }

    /// Replace one row in place without changing its serial, authority or label.
    pub(super) fn with_hint(
        &self,
        row: RowIndex,
        hint: Option<SharedBytes>,
    ) -> Result<Self, Error> {
        let mut rows = slots(self.rows.len())?;
        rows.extend(self.rows.iter().map(Row::shared));
        rows.get_mut(row.get()).ok_or(Error::Conflict)?.hint = hint;
        Ok(Self {
            rows,
            directory: self.directory.clone(),
        })
    }

    pub(super) fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub(super) fn resolve(&self, key: SecretKeyView<'_>) -> Option<&Zone> {
        if self.directory.starts.is_empty() {
            return self
                .rows
                .first()
                .map(Row::zone)
                .filter(|zone| zone.matches(key));
        }
        self.directory
            .starts
            .iter()
            .map(|&start| self.directory.zone_at(&self.rows, start))
            .find(|zone| zone.matches(key))
    }

    pub(super) fn label(&self, zone: &Zone, label: &[u8]) -> Option<RowIndex> {
        self.scope(zone).label(label)
    }

    pub(super) fn zone_rows<'a>(&'a self, zone: &Zone) -> impl Iterator<Item = &'a Row> {
        self.serial_range(Some(zone)).map(|at| self.serial_row(at))
    }

    pub(super) fn scope(&self, zone: &Zone) -> ZoneScope<'_> {
        ZoneScope {
            image: self,
            labels: self
                .directory
                .zone_range(&self.rows, zone)
                .unwrap_or_default(),
        }
    }

    pub(super) fn serial_range(&self, zone: Option<&Zone>) -> Range<usize> {
        zone.map_or(0..self.rows.len(), |zone| self.scope(zone).serial_range())
    }

    pub(super) fn serial_row(&self, at: usize) -> &Row {
        let position = if at < self.rows.len() {
            at
        } else {
            self.directory.order.at(at)
        };
        &self.rows[position]
    }

    pub(super) fn storage_cost(&self) -> Result<usize, Error> {
        let row_bytes = self
            .rows
            .capacity()
            .checked_mul(size_of::<Row>())
            .ok_or(Error::Overflow)?;
        let order_bytes = self.directory.order.storage_cost()?;
        let zone_bytes = self
            .directory
            .starts
            .capacity()
            .checked_mul(size_of::<u32>())
            .ok_or(Error::Overflow)?;
        super::retained_cost([
            row_bytes,
            super::rc_cost::<Directory>()?,
            order_bytes,
            zone_bytes,
        ])
    }
}

pub(super) struct ZoneScope<'a> {
    image: &'a ImageRows,
    labels: Range<usize>,
}

impl ZoneScope<'_> {
    pub(super) fn label(&self, label: &[u8]) -> Option<RowIndex> {
        let row = self
            .image
            .directory
            .order
            .search(self.labels.clone(), |row| {
                self.image.rows[row].label().cmp(label)
            })?;
        RowIndex::new(row).ok()
    }

    /// A STORE changes one zone; all of the other original rows survive.
    pub(super) fn zones_after(&self, total: usize) -> Result<usize, Error> {
        let old = self.labels.len();
        let untouched = self.image.rows.len() - old;
        let new = total.checked_sub(untouched).ok_or(Error::Conflict)?;
        let zones = if self.image.rows.is_empty() {
            0
        } else {
            self.image.directory.starts.len().max(1)
        };
        Ok(zones - usize::from(old != 0) + usize::from(new != 0))
    }

    fn serial_range(&self) -> Range<usize> {
        if self.image.directory.starts.is_empty() {
            return self.labels.clone();
        }
        // Global offsets are direct. The second half of `order` has each
        // contiguous group in serial order, at these same group offsets.
        let rows = self.image.rows.len();
        (rows + self.labels.start)..(rows + self.labels.end)
    }
}

struct Directory {
    order: Order,
    // Shared boundaries in both orders, omitted when the whole image is one zone.
    starts: Vec<u32>,
}

impl Directory {
    fn new(rows: &[Row], mut order: Order, zones: usize) -> Result<Self, Error> {
        if zones <= 1 {
            if usize::from(!rows.is_empty()) != zones {
                return Err(Error::Conflict);
            }
            return Ok(Self {
                order,
                starts: Vec::new(),
            });
        }
        let mut starts = slots(zones)?;
        let mut last = None;
        for offset in 0..rows.len() {
            let identity = rows[order.at(offset)].zone().identity();
            if last != Some(identity) {
                if starts.len() == zones {
                    return Err(Error::Conflict);
                }
                starts.push(u32::try_from(offset).map_err(|_| Error::Capacity)?);
                last = Some(identity);
            }
        }
        if starts.len() != zones {
            return Err(Error::Conflict);
        }
        order.append_serial_order(&starts)?;
        Ok(Self { order, starts })
    }

    fn zone_at<'a>(&self, rows: &'a [Row], start: u32) -> &'a Zone {
        rows[self.order.at(start as usize)].zone()
    }

    fn zone_range(&self, rows: &[Row], zone: &Zone) -> Option<Range<usize>> {
        if self.starts.is_empty() {
            return (rows.first()?.zone().identity() == zone.identity()).then_some(0..rows.len());
        }
        let index = self
            .starts
            .binary_search_by_key(&zone.identity(), |&start| {
                self.zone_at(rows, start).identity()
            })
            .ok()?;
        let start = self.starts[index] as usize;
        let end = self
            .starts
            .get(index + 1)
            .map_or(rows.len(), |&end| end as usize);
        Some(start..end)
    }
}

fn compare(rows: &[Row], left: usize, right: usize) -> Ordering {
    let left = &rows[left];
    let right = &rows[right];
    left.zone()
        .identity()
        .cmp(&right.zone().identity())
        .then_with(|| left.label().cmp(right.label()))
}

pub(super) fn slots<T>(count: usize) -> Result<Vec<T>, Error> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(|_| Error::Capacity)?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Budget, image_cost, snapshot};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "The snapshot refuses an otherwise valid directory with unbudgeted spare slots."
    )]
    fn retained_image_budget_includes_directory_capacity() -> Result<(), Error> {
        let mut image = ImageRows::recover(Vec::new(), 0)?;
        let empty_cost = image_cost(&image)?;
        let directory = Directory {
            order: Order::new(16, true)?,
            starts: slots(4)?,
        };
        let needed = empty_cost
            + directory.order.storage_cost()?
            + directory.starts.capacity() * size_of::<u32>();
        image.directory = Shared::new(directory);

        let maximum = needed - 1;
        let budget = Shared::new(Budget::new(maximum));
        let retained = snapshot(image, 0, budget.reserve(maximum)?, maximum);
        assert!(matches!(retained, Err(Error::Capacity)));
        assert!(budget.reserve(maximum).is_ok());
        Ok(())
    }
}
