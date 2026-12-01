//! Preflight both output rows and close indexing against the same budget.

use super::super::storage::{growth, install, minimum, table_bytes};
use super::{Backlog, Row, Slot, Vec, add, bytes};
use gnunet_types::Error;

#[derive(Default)]
pub(in crate::service) struct Growth<'i> {
    rows: Vec<Row<'i>>,
    closing: Vec<Slot>,
}

impl<'i> Growth<'i> {
    pub(in crate::service) fn bytes(&self) -> Result<usize, Error> {
        add(bytes(&self.rows)?, bytes(&self.closing)?)
    }

    pub(super) fn install(self, queue: &mut Backlog<'i>) {
        install(self.rows, &mut queue.rows);
        install(self.closing, &mut queue.closing);
    }
}

pub(in crate::service) struct Reservation<'a, 'i> {
    queue: &'a Backlog<'i>,
    new_rows: usize,
    new_closes: usize,
}

impl<'i> Backlog<'i> {
    pub(in crate::service) fn initial_bytes() -> Result<usize, Error> {
        table_bytes::<Row<'i>>(1)
    }

    pub(in crate::service) fn growth_for(
        &self,
        additional: usize,
        closes: usize,
    ) -> Result<Reservation<'_, 'i>, Error> {
        Ok(Reservation {
            queue: self,
            new_rows: add(self.len(), additional)?.saturating_sub(self.rows.len()),
            new_closes: closes,
        })
    }
}

impl<'i> Reservation<'_, 'i> {
    pub(in crate::service) fn minimum(&self) -> Result<usize, Error> {
        add(
            minimum(&self.queue.rows, self.new_rows)?,
            minimum(&self.queue.closing, self.new_closes)?,
        )
    }

    pub(in crate::service) fn reserve(
        self,
        limit: usize,
        mut spare: usize,
    ) -> Result<Growth<'i>, Error> {
        Ok(Growth {
            rows: growth(&self.queue.rows, self.new_rows, limit, &mut spare)?,
            closing: growth(&self.queue.closing, self.new_closes, limit, &mut spare)?,
        })
    }
}
