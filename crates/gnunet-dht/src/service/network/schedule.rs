//! Canonical expiry and retry timing for bounded, ordered owner queues.

use super::queue::remove_owned;
use alloc::collections::VecDeque;
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;

#[derive(Default)]
pub(super) enum Expiry {
    #[default]
    Empty,
    First {
        at: u64,
        count: usize,
    },
    // The last row with the recorded minimum was removed.
    Rescan,
}

impl Expiry {
    pub(super) fn add(&mut self, at: u64) {
        match self {
            Self::First { at: first, count } if at == *first => *count += 1,
            Self::First { at: first, .. } if at < *first => *self = Self::First { at, count: 1 },
            Self::Empty => *self = Self::First { at, count: 1 },
            _ => {}
        }
    }

    pub(super) fn remove(&mut self, at: u64) {
        if let Self::First { at: first, count } = self
            && at == *first
        {
            *count -= 1;
            if *count == 0 {
                *self = Self::Rescan;
            }
        }
    }

    pub(super) fn needs_pass(&self, now: u64) -> bool {
        match self {
            Self::Empty => false,
            Self::First { at, .. } => *at <= now,
            Self::Rescan => true,
        }
    }

    pub(super) fn refresh(&mut self, deadlines: impl Iterator<Item = u64>) {
        if matches!(self, Self::Rescan) {
            *self = Self::Empty;
            for at in deadlines {
                self.add(at);
            }
        }
    }

    pub(super) fn next(&self, deadlines: impl Iterator<Item = u64>) -> Option<u64> {
        match self {
            Self::Empty => None,
            Self::First { at, .. } => Some(*at),
            Self::Rescan => deadlines.min(),
        }
    }
}

pub(super) trait RetryRecord {
    fn retry_at(&self) -> u64;
}

struct Observation<K> {
    context: K,
    first: Option<u64>,
}

/// The context identifies eligibility for unchanged rows. An append cannot
/// change the eligibility of an existing row under the same context.
pub(super) struct Retries<R, K> {
    rows: VecDeque<R>,
    limit: usize,
    observed: Option<Observation<K>>,
}

impl<R: RetryRecord, K: Copy + Eq> Retries<R, K> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<R>(limit)?;
        Ok(Self {
            rows: VecDeque::new(),
            limit,
            observed: None,
        })
    }

    pub(super) fn rows(&self) -> &VecDeque<R> {
        &self.rows
    }

    pub(super) fn reserve(&mut self, additional: usize) -> Result<(), Error> {
        try_reserve_bounded_deque(&mut self.rows, self.limit, additional)
    }

    /// Check the new row against the saved context, which may become current again.
    pub(super) fn push(&mut self, row: R, open: impl FnOnce(&R, K) -> bool) {
        debug_assert!(
            self.rows.len() < self.rows.capacity(),
            "retry rows must be reserved"
        );
        if let Some(seen) = self.observed.as_mut()
            && open(&row, seen.context)
        {
            include(&mut seen.first, row.retry_at());
        }
        self.rows.push_back(row);
    }

    pub(super) fn edit(&mut self, index: usize) -> &mut R {
        self.observed = None;
        &mut self.rows[index]
    }

    pub(super) fn edit_all(&mut self) -> impl Iterator<Item = &mut R> {
        self.observed = None;
        self.rows.iter_mut()
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<R> {
        let row = self.rows.remove(index)?;
        Self::forget_if_first(&mut self.observed, &row);
        reclaim_sparse_deque(&mut self.rows);
        Some(row)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&R) -> bool) {
        self.rows.retain(|row| {
            let keep = keep(row);
            if !keep {
                Self::forget_if_first(&mut self.observed, row);
            }
            keep
        });
        reclaim_sparse_deque(&mut self.rows);
    }

    pub(super) fn remove_where(
        &mut self,
        mut remove: impl FnMut(&R) -> bool,
        mut release: impl FnMut(R),
    ) {
        let observed = &mut self.observed;
        remove_owned(
            &mut self.rows,
            |row| remove(row),
            |row| {
                Self::forget_if_first(observed, &row);
                release(row);
            },
        );
        reclaim_sparse_deque(&mut self.rows);
    }

    pub(super) fn drain(&mut self) -> impl Iterator<Item = R> + '_ {
        self.observed = None;
        core::mem::take(&mut self.rows).into_iter()
    }

    pub(super) fn clear(&mut self) {
        self.observed = None;
        self.rows = VecDeque::new();
    }

    fn forget_if_first(observed: &mut Option<Observation<K>>, row: &R) {
        if observed
            .as_ref()
            .is_some_and(|seen| seen.first == Some(row.retry_at()))
        {
            *observed = None;
        }
    }

    /// After a turn found no eligible row, reuse that observation until its
    /// scheduling context or records change. Time moving backwards cannot
    /// make a retry runnable before its original target.
    pub(super) fn due(
        &mut self,
        now: u64,
        cursor: usize,
        context: K,
        open: impl Fn(&R) -> bool,
    ) -> Option<usize> {
        let len = self.rows.len();
        if len == 0
            || self
                .observed
                .as_ref()
                .is_some_and(|seen| seen.context == context && seen.first.is_none_or(|at| now < at))
        {
            return None;
        }
        let start = cursor % len;
        let mut first = None;
        let tail = self.rows.range(start..).zip(start..len);
        let head = self.rows.range(..start).zip(0..start);
        for (row, index) in tail.chain(head) {
            if open(row) {
                let at = row.retry_at();
                if at <= now {
                    return Some(index);
                }
                include(&mut first, at);
            }
        }
        self.observed = Some(Observation { context, first });
        None
    }

    pub(super) fn next(&self, context: K, open: impl Fn(&R) -> bool) -> Option<u64> {
        match &self.observed {
            Some(seen) if seen.context == context => seen.first,
            _ => self
                .rows
                .iter()
                .filter(|row| open(row))
                .map(RetryRecord::retry_at)
                .min(),
        }
    }
}

fn include(first: &mut Option<u64>, at: u64) {
    *first = Some(first.map_or(at, |old| old.min(at)));
}
