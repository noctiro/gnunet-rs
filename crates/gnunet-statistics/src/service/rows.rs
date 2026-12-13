//! Stable metric slots, name lookup and subsystem-local move-to-front order.

use super::{Row, Selector, Slot, Statistics};
use core::{cmp::Ordering, num::NonZeroU32};
use gnunet_types::Error;

pub(super) type RowId = Slot<Links>;

#[derive(Clone, Copy)]
enum Subsystem {
    Anchor {
        first: RowId,
        older: Option<RowId>,
        count: u32,
    },
    Member(RowId),
}

#[derive(Clone, Copy)]
pub(super) struct Links {
    id: RowId,
    subsystem: Subsystem,
    newer: Option<RowId>,
    older: Option<RowId>,
}

impl Links {
    pub(super) const fn uid(self) -> u32 {
        self.id.word().get() - 1
    }

    fn anchor(self) -> RowId {
        match self.subsystem {
            Subsystem::Anchor { .. } => self.id,
            Subsystem::Member(anchor) => anchor,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum VacantName {
    Indexed(usize),
    Scanned(Option<RowId>),
}

pub(super) struct PreparedRow<const N: usize> {
    pub(super) row: Row<N>,
    position: Option<usize>,
    order: u64,
}

impl<const N: usize> PreparedRow<N> {
    pub(super) const fn index(&self) -> usize {
        self.row.links.id.index()
    }
}

impl<const R: usize, const N: usize, const C: usize, const W: usize, const E: usize>
    Statistics<R, N, C, W, E>
{
    fn name_search(&self, names: &[u32], selector: Selector<'_>) -> Result<usize, usize> {
        let rows = &self.rows[..self.row_count];
        let target = (selector.subsystem, selector.name);
        let mut range = 0..names.len();
        while !range.is_empty() {
            let position = range.start.midpoint(range.end);
            let Some(row) = &rows[names[position] as usize] else {
                return Err(position);
            };
            let key = row.selector();
            match (key.subsystem, key.name).cmp(&target) {
                Ordering::Equal => return Ok(position),
                Ordering::Less => range.start = position + 1,
                Ordering::Greater => range.end = position,
            }
        }
        Err(range.start)
    }

    pub(super) fn find_row(&self, selector: Selector<'_>) -> Result<usize, VacantName> {
        if self.allocated {
            let names = &self.name_index[..self.row_count];
            return self
                .name_search(names, selector)
                .map(|found| names[found] as usize)
                .map_err(VacantName::Indexed);
        }

        let mut anchor = None;
        for (index, row) in self.rows[..self.row_count].iter().enumerate() {
            if let Some(row) = row {
                let name = row.selector();
                if name.subsystem == selector.subsystem {
                    if name.name == selector.name {
                        return Ok(index);
                    }
                    anchor = Some(row.links.anchor());
                }
            }
        }
        Err(VacantName::Scanned(anchor))
    }

    fn vacant_anchor(&self, vacant: VacantName, subsystem: &[u8]) -> Option<RowId> {
        let position = match vacant {
            VacantName::Indexed(position) => position,
            VacantName::Scanned(anchor) => return anchor,
        };
        let names = &self.name_index[..self.row_count];
        [position.checked_sub(1), Some(position)]
            .into_iter()
            .flatten()
            .filter_map(|at| names.get(at))
            .filter_map(|&id| self.rows[id as usize].as_ref())
            .find(|row| row.selector().subsystem == subsystem)
            .map(|row| row.links.anchor())
    }

    pub(super) fn prepare_new_row(
        &self,
        selector: Selector<'_>,
        order: u64,
        vacant: VacantName,
    ) -> Result<PreparedRow<N>, Error> {
        if self.row_count >= self.limits.max_rows
            || (self.allocated && selector.encoded_names_len()? > self.available_bytes()?)
        {
            return Err(Error::Capacity);
        }
        // Rows are never removed: the next slot is also the next stable UID.
        let uid = u32::try_from(self.row_count).map_err(|_| Error::Overflow)?;
        if uid >= crate::PERSIST_BIT {
            return Err(Error::Overflow);
        }
        let id = RowId::from_word(NonZeroU32::MIN.saturating_add(uid));
        let subsystem = match self.vacant_anchor(vacant, selector.subsystem) {
            Some(anchor) => Subsystem::Member(anchor),
            None => Subsystem::Anchor {
                first: id,
                older: self.first_subsystem,
                count: 1,
            },
        };
        let links = Links {
            id,
            subsystem,
            newer: None,
            older: None,
        };
        Ok(PreparedRow {
            row: Row::new(selector, links, self.allocated)?,
            position: match vacant {
                VacantName::Indexed(position) => Some(position),
                VacantName::Scanned(_) => None,
            },
            order,
        })
    }

    pub(super) fn install_row(&mut self, row: PreparedRow<N>) {
        let index = row.index();
        if let Some(at) = row.position {
            self.name_index.copy_within(at..index, at + 1);
            self.name_index[at] = row.row.links.uid();
        }
        let links = row.row.links;
        self.order = row.order;
        self.rows[index] = Some(row.row);
        self.row_count += 1;
        match links.subsystem {
            Subsystem::Anchor { .. } => self.first_subsystem = Some(links.id),
            Subsystem::Member(anchor) => {
                if let Some(row) = &mut self.rows[anchor.index()]
                    && let Subsystem::Anchor { count, .. } = &mut row.links.subsystem
                {
                    *count += 1;
                }
                self.prepend(links);
            }
        }
    }

    pub(super) fn promote(&mut self, index: usize) {
        let Some(links) = self.rows[index].as_ref().map(|row| row.links) else {
            return;
        };
        let Some(newer) = links.newer else { return };
        if let Some(row) = &mut self.rows[newer.index()] {
            row.links.older = links.older;
        }
        if let Some(older) = links.older
            && let Some(row) = &mut self.rows[older.index()]
        {
            row.links.newer = Some(newer);
        }
        self.prepend(links);
    }

    fn prepend(&mut self, links: Links) {
        let Some(anchor) = &mut self.rows[links.anchor().index()] else {
            return;
        };
        let Subsystem::Anchor { first, .. } = &mut anchor.links.subsystem else {
            return;
        };
        let previous = core::mem::replace(first, links.id);
        if let Some(row) = &mut self.rows[previous.index()] {
            row.links.newer = Some(links.id);
        }
        if let Some(row) = &mut self.rows[links.id.index()] {
            row.links.newer = None;
            row.links.older = Some(previous);
        }
    }

    pub(super) fn ordered_rows(&self) -> Ordered<'_, N> {
        Ordered {
            rows: &self.rows,
            group: self.first_subsystem,
            next: None,
            name: &[],
            remaining: self.row_count,
        }
    }

    pub(super) fn matching_rows<'a>(&'a self, selector: Selector<'a>) -> Ordered<'a, N> {
        let mut ordered = self.ordered_rows();
        if selector.subsystem.is_empty() {
            ordered.name = selector.name;
            return ordered;
        }
        ordered.group = None;
        ordered.remaining = 0;
        let found = self.find_row(selector);
        if !selector.name.is_empty() {
            if let Ok(index) = found
                && let Some(row) = &self.rows[index]
            {
                ordered.next = Some(row.links.id);
                ordered.remaining = 1;
            }
            return ordered;
        }
        let anchor = match found {
            Ok(index) => self.rows[index].as_ref().map(|row| row.links.anchor()),
            Err(vacant) => self.vacant_anchor(vacant, selector.subsystem),
        };
        if let Some(anchor) = anchor
            && let Some(row) = &self.rows[anchor.index()]
            && let Subsystem::Anchor { first, count, .. } = row.links.subsystem
        {
            ordered.next = Some(first);
            ordered.remaining = count as usize;
        }
        ordered
    }
}

#[derive(Clone)]
pub(super) struct Ordered<'a, const N: usize> {
    rows: &'a [Option<Row<N>>],
    group: Option<RowId>,
    next: Option<RowId>,
    name: &'a [u8],
    pub(super) remaining: usize,
}

impl<const N: usize> Ordered<'_, N> {
    #[cfg(feature = "alloc")]
    pub(super) fn matching_count(&self) -> usize {
        if self.name.is_empty() {
            self.remaining
        } else {
            self.clone().count()
        }
    }
}

impl<'a, const N: usize> Iterator for Ordered<'a, N> {
    type Item = &'a Row<N>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining != 0 {
            if self.next.is_none() {
                let anchor = self.rows[self.group?.index()].as_ref()?;
                let Subsystem::Anchor { first, older, .. } = anchor.links.subsystem else {
                    return None;
                };
                self.next = Some(first);
                self.group = older;
            }
            let row = self.rows[self.next?.index()].as_ref()?;
            self.next = row.links.older;
            self.remaining -= 1;
            if self.name.is_empty() || row.selector().name == self.name {
                return Some(row);
            }
        }
        None
    }
}
