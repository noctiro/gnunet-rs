//! Original jobs and their unread terminal receipts share one admission limit.

use super::{Event, Reason};
use crate::time::Bounds;
use gnunet_crypto::{EddsaPublicKey, EddsaSignature};
use gnunet_pils::client::{Epoch, OperationId};
use gnunet_resources::{try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;
use std::collections::VecDeque;
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Sign(EddsaPublicKey),
    Feed,
}

pub(super) struct Row<'id, J> {
    pub(super) operation: OperationId<'id>,
    pub(super) epoch: Epoch<'id>,
    pub(super) origin: J,
    pub(super) kind: Kind,
    pub(super) bounds: Bounds,
    pub(super) cancelled: bool,
    pub(super) retire: Option<Instant>,
}

pub(super) enum Outcome {
    Signature {
        peer: EddsaPublicKey,
        signature: EddsaSignature,
    },
    FeedWritten,
    Failed(Reason),
}

struct Receipt<J> {
    origin: J,
    outcome: Outcome,
}

impl<J> Receipt<J> {
    fn into_event<'id>(self) -> Event<'id, J> {
        let Self { origin, outcome } = self;
        match outcome {
            Outcome::Signature { peer, signature } => Event::Signature {
                origin,
                peer,
                signature,
            },
            Outcome::FeedWritten => Event::FeedWritten(origin),
            Outcome::Failed(reason) => Event::Failed { origin, reason },
        }
    }
}

pub(super) struct Jobs<'id, J> {
    live: Vec<Row<'id, J>>,
    completed: VecDeque<Receipt<J>>,
    limit: usize,
}

/// Holds room for the job and its terminal before native submission.
pub(super) struct Admission<'rows, 'id, J>(&'rows mut Vec<Row<'id, J>>);

impl<'id, J> Admission<'_, 'id, J> {
    pub(super) fn insert(self, row: Row<'id, J>) {
        self.0.push(row);
    }
}

impl<'id, J> Jobs<'id, J> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Row<'id, J>>(limit)?;
        validate_array_capacity::<Receipt<J>>(limit)?;
        Ok(Self {
            live: Vec::new(),
            completed: VecDeque::new(),
            limit,
        })
    }

    pub(super) fn live(&self) -> &[Row<'id, J>] {
        &self.live
    }

    pub(super) fn live_mut(&mut self) -> &mut [Row<'id, J>] {
        &mut self.live
    }

    pub(super) fn full(&self) -> bool {
        self.live.len() + self.completed.len() == self.limit
    }

    pub(super) fn reserve(&mut self) -> Result<Admission<'_, 'id, J>, Error> {
        try_reserve_bounded_deque(&mut self.completed, self.limit, self.live.len() + 1)?;
        try_reserve_bounded(&mut self.live, self.limit, 1)?;
        Ok(Admission(&mut self.live))
    }

    pub(super) fn complete(&mut self, index: usize, outcome: Outcome) {
        let row = self.live.remove(index);
        self.completed.push_back(Receipt {
            origin: row.origin,
            outcome,
        });
    }

    pub(super) fn retire(&mut self, mut reason: impl FnMut(&Row<'id, J>) -> Reason) {
        for row in self.live.drain(..) {
            let outcome = Outcome::Failed(reason(&row));
            self.completed.push_back(Receipt {
                origin: row.origin,
                outcome,
            });
        }
    }

    pub(super) fn take(&mut self) -> Option<Event<'id, J>> {
        self.completed.pop_front().map(Receipt::into_event)
    }
}
