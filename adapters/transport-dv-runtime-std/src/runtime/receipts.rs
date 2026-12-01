use super::{InputRow, Instance, OutputRow, Protocol, Token, metadata};
use std::cell::Cell;
use std::ops::{Index, IndexMut};

pub(super) trait Receipt<'id> {
    fn token(&self) -> Token<'id>;
}

impl<'id, J> Receipt<'id> for InputRow<'_, 'id, '_, '_, J> {
    fn token(&self) -> Token<'id> {
        self.token
    }
}

impl<'id, J> Receipt<'id> for OutputRow<'_, 'id, '_, J> {
    fn token(&self) -> Token<'id> {
        self.token
    }
}

/// Dense receipt rows for polling. Successive callbacks for the same packet
/// share a position hint; its original token is checked on every lookup.
pub(super) struct Receipts<'id, R> {
    domain: &'id Instance,
    rows: Vec<R>,
    recent: Cell<usize>,
    limit: usize,
}

impl<'id, R: Receipt<'id>> Receipts<'id, R> {
    pub(super) fn new(domain: &'id Instance, limit: usize) -> Result<Self, Protocol> {
        Ok(Self {
            domain,
            rows: metadata::empty(limit)?,
            recent: Cell::new(0),
            limit,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.len() >= self.limit
    }

    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    pub(super) fn as_slice(&self) -> &[R] {
        &self.rows
    }

    pub(super) fn iter(&self) -> std::slice::Iter<'_, R> {
        self.rows.iter()
    }

    pub(super) fn reserve(&mut self) -> Result<(), Protocol> {
        metadata::reserve(&mut self.rows, self.limit)
    }

    pub(super) fn push(&mut self, row: R) {
        debug_assert!(std::ptr::eq(row.token().domain, self.domain));
        self.rows.push(row);
    }

    pub(super) fn position(&self, token: Token<'_>) -> Result<usize, Protocol> {
        if !std::ptr::eq(token.domain, self.domain) {
            return Err(Protocol::Stale);
        }
        let recent = self.recent.get();
        let matches = |row: &R| {
            let retained = row.token();
            retained.serial == token.serial && std::ptr::eq(retained.domain, token.domain)
        };
        if self.rows.get(recent).is_some_and(matches) {
            return Ok(recent);
        }
        let index = self.rows.iter().position(matches).ok_or(Protocol::Stale)?;
        self.recent.set(index);
        Ok(index)
    }

    pub(super) fn swap_remove(&mut self, index: usize) -> R {
        // The hint is checked on read, including when a different receipt
        // moves here or the old position falls outside the live rows.
        self.rows.swap_remove(index)
    }
}

impl<R> Index<usize> for Receipts<'_, R> {
    type Output = R;

    fn index(&self, index: usize) -> &R {
        &self.rows[index]
    }
}

impl<R> IndexMut<usize> for Receipts<'_, R> {
    fn index_mut(&mut self, index: usize) -> &mut R {
        &mut self.rows[index]
    }
}
