//! UID-ordered metadata pages with direct UID and live-rank lookup.

use super::Stored;
use std::{
    collections::{TryReserveError, VecDeque, vec_deque},
    slice,
};

// Bound the metadata moved by an in-page deletion or merge.
const PAGE_ROWS: usize = (8 * 1024) / size_of::<Stored>();

#[derive(Default)]
pub(super) struct Rows {
    pages: VecDeque<Page>,
    len: usize,
}

struct Page {
    data: Vec<Stored>,
    last_uid: u64,
    end_rank: usize,
    replication: Replication,
}

// A page can answer how many rows share its highest replication score without
// visiting the rows. The summary is derived in memory, including on recovery.
#[derive(Clone, Copy, Default)]
struct Replication {
    score: u32,
    count: usize,
}

impl Replication {
    fn one(score: u32) -> Self {
        Self { score, count: 1 }
    }

    fn include(&mut self, other: Self) {
        if other.score > self.score {
            *self = other;
        } else if other.score == self.score {
            self.count += other.count;
        }
    }
}

impl Page {
    fn remove_top_replicas(&mut self, count: usize) {
        self.replication.count -= count;
        if self.replication.count == 0 {
            self.replication = Replication::default();
            for row in &self.data {
                self.replication
                    .include(Replication::one(row.meta.replication));
            }
        }
    }
}

pub(super) struct Append<'rows> {
    len: &'rows mut usize,
    target: Target<'rows>,
    row: Stored,
}

enum Target<'rows> {
    Tail(&'rows mut Page),
    New {
        pages: &'rows mut VecDeque<Page>,
        data: Vec<Stored>,
    },
}

impl Append<'_> {
    pub(super) fn publish(self) {
        *self.len += 1;
        let last_uid = self.row.meta.uid;
        let end_rank = *self.len;
        let replication = Replication::one(self.row.meta.replication);
        match self.target {
            Target::Tail(page) => {
                page.data.push(self.row);
                page.last_uid = last_uid;
                page.end_rank = end_rank;
                page.replication.include(replication);
            }
            Target::New { pages, mut data } => {
                data.push(self.row);
                pages.push_back(Page {
                    data,
                    last_uid,
                    end_rank,
                    replication,
                });
            }
        }
    }
}

pub(super) struct Replace<'rows> {
    page: &'rows mut Page,
    slot: usize,
    row: Stored,
}

impl Replace<'_> {
    pub(super) fn publish(self) {
        let previous = self.page.data[self.slot].meta.replication;
        let next = self.row.meta.replication;
        self.page.data[self.slot] = self.row;
        if previous == next {
            return;
        }
        if previous == self.page.replication.score && next < previous {
            self.page.remove_top_replicas(1);
        } else {
            self.page.replication.include(Replication::one(next));
        }
    }
}

impl Rows {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn page_for(&self, uid: u64) -> usize {
        if self.pages.back().is_some_and(|page| page.last_uid < uid) {
            return self.pages.len();
        }
        self.pages.partition_point(|page| page.last_uid < uid)
    }

    pub(super) fn get(&self, uid: u64) -> Option<&Stored> {
        let page = self.pages.get(self.page_for(uid))?;
        position(&page.data, uid).ok().map(|slot| &page.data[slot])
    }

    /// Hold a caller-validated replacement without changing the live page.
    pub(super) fn prepare_replace(&mut self, row: Stored) -> Option<Replace<'_>> {
        let uid = row.meta.uid;
        let index = self.page_for(uid);
        let page = self.pages.get_mut(index)?;
        let slot = position(&page.data, uid).ok()?;
        Some(Replace { page, slot, row })
    }

    pub(super) fn by_rank(&self, rank: usize) -> Option<&Stored> {
        let index = self.pages.partition_point(|page| page.end_rank <= rank);
        let page = self.pages.get(index)?;
        page.data.get(rank - (page.end_rank - page.data.len()))
    }

    /// Pick a UID rank among the rows with the highest replication score.
    pub(super) fn highest_replication(
        &self,
        choose_rank: impl FnOnce(usize) -> usize,
    ) -> Option<&Stored> {
        let mut best = Replication::default();
        for page in &self.pages {
            best.include(page.replication);
        }
        if best.count == 0 {
            return None;
        }
        let mut rank = choose_rank(best.count);
        if best.count == self.len {
            return self.by_rank(rank);
        }
        for page in &self.pages {
            if page.replication.score == best.score {
                if rank < page.replication.count {
                    if page.replication.count == page.data.len() {
                        return page.data.get(rank);
                    }
                    return page
                        .data
                        .iter()
                        .filter(|row| row.meta.replication == best.score)
                        .nth(rank);
                }
                rank -= page.replication.count;
            }
        }
        None
    }

    pub(super) fn iter(&self) -> Iter<'_> {
        self.at_or_after(0)
    }

    pub(super) fn at_or_after(&self, uid: u64) -> Iter<'_> {
        let index = self.page_for(uid);
        let preceding = self.end_before(index);
        let mut rest = self.pages.range(index..);
        let (skip, current) = rest.next().map_or((0, &[][..]), |page| {
            let skip = page.data.partition_point(|row| row.meta.uid < uid);
            (skip, &page.data[skip..])
        });
        Iter {
            current: current.iter(),
            rest,
            len: self.len - preceding - skip,
        }
    }

    /// Reserve an append of a caller-validated UID above the current tail.
    /// Dropping the reservation leaves every live row and rank unchanged.
    pub(super) fn prepare_append(&mut self, row: Stored) -> Result<Append<'_>, TryReserveError> {
        let available_tail = self
            .pages
            .len()
            .checked_sub(1)
            .filter(|&index| self.pages[index].data.len() < PAGE_ROWS);
        let target = if let Some(index) = available_tail {
            let page = &mut self.pages[index];
            let needed = page.data.len() + 1;
            if needed > page.data.capacity() {
                let capacity = needed.next_power_of_two().min(PAGE_ROWS);
                page.data.try_reserve_exact(capacity - page.data.len())?;
            }
            Target::Tail(page)
        } else {
            let mut data = Vec::new();
            data.try_reserve_exact(if self.pages.is_empty() { 1 } else { PAGE_ROWS })?;
            self.pages.try_reserve(1)?;
            Target::New {
                pages: &mut self.pages,
                data,
            }
        };
        Ok(Append {
            target,
            len: &mut self.len,
            row,
        })
    }

    /// Remove a strictly ascending UID sequence. Only pages with matching
    /// rows move metadata; neighbouring sparse pages can share the existing
    /// left allocation. Refresh rank boundaries once for the whole batch.
    pub(super) fn delete_sorted(
        &mut self,
        uids: impl Iterator<Item = u64>,
        mut on_remove: impl FnMut(&Stored),
    ) {
        let mut uids = uids.peekable();
        let mut first_changed = None;
        while let Some(uid) = uids.next() {
            let index = self.page_for(uid);
            let Some(page) = self.pages.get_mut(index) else {
                break;
            };
            let old_len = page.data.len();
            let last = page.last_uid;
            let score = page.replication.score;
            let mut removed_top = 0;
            let mut remove = |row: &Stored| {
                removed_top += usize::from(row.meta.replication == score);
                on_remove(row);
            };
            if uids.peek().is_some_and(|next| *next <= last) {
                let mut next = Some(uid);
                page.data.retain(|row| {
                    while next.is_some_and(|uid| uid < row.meta.uid) {
                        next = uids.next_if(|uid| *uid <= last);
                    }
                    if next == Some(row.meta.uid) {
                        remove(row);
                        next = uids.next_if(|uid| *uid <= last);
                        false
                    } else {
                        true
                    }
                });
            } else if let Ok(slot) = position(&page.data, uid) {
                remove(&page.data.remove(slot));
            }
            let removed = old_len - page.data.len();
            if removed != 0 {
                first_changed.get_or_insert(index);
                self.len -= removed;
                if page.data.is_empty() && self.len != 0 {
                    self.pages.remove(index);
                } else {
                    page.last_uid = page.data.last().map_or(0, |last| last.meta.uid);
                    page.remove_top_replicas(removed_top);
                }
            }
        }
        if let Some(first) = first_changed {
            self.compact_from(first.saturating_sub(1));
        }
    }

    fn end_before(&self, index: usize) -> usize {
        index
            .checked_sub(1)
            .map_or(0, |previous| self.pages[previous].end_rank)
    }

    fn compact_from(&mut self, first: usize) {
        let mut end_rank = self.end_before(first);
        let mut index = first;
        while index < self.pages.len() {
            while self
                .pages
                .get(index + 1)
                .is_some_and(|right| self.pages[index].data.len() + right.data.len() <= PAGE_ROWS)
            {
                let Some(right) = self.pages.remove(index + 1) else {
                    break;
                };
                let left = &mut self.pages[index];
                // Every page with a successor has already grown to PAGE_ROWS.
                left.data.extend(right.data);
                left.last_uid = right.last_uid;
                left.replication.include(right.replication);
            }
            let page = &mut self.pages[index];
            end_rank += page.data.len();
            page.end_rank = end_rank;
            index += 1;
        }
    }
}

fn position(rows: &[Stored], uid: u64) -> Result<usize, usize> {
    rows.binary_search_by_key(&uid, |row| row.meta.uid)
}

#[derive(Clone)]
pub(super) struct Iter<'rows> {
    current: slice::Iter<'rows, Stored>,
    rest: vec_deque::Iter<'rows, Page>,
    len: usize,
}

impl<'rows> Iterator for Iter<'rows> {
    type Item = &'rows Stored;

    fn next(&mut self) -> Option<Self::Item> {
        let row = self.current.next().or_else(|| {
            self.current = self.rest.next()?.data.iter();
            self.current.next()
        })?;
        self.len -= 1;
        Some(row)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.len, Some(self.len))
    }
}

impl ExactSizeIterator for Iter<'_> {}

#[cfg(test)]
mod tests;
