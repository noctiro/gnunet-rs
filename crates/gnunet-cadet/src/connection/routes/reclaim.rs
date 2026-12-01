//! Reclaimable routes linked in the order their last original obligation ended.

use crate::connection::{
    RouteRecord, RouteSlot,
    frames::RouteIndex,
    lifecycle::{ReclaimLinks, RouteState},
};
use gnunet_types::Error;

#[derive(Default)]
pub(super) struct Reclaims {
    first: Option<RouteIndex>,
    last: Option<RouteIndex>,
}

impl Reclaims {
    pub(super) const fn first(&self) -> Option<RouteIndex> {
        self.first
    }

    pub(super) fn append<const P: usize>(
        &mut self,
        slots: &mut [RouteSlot<P>],
        index: RouteIndex,
    ) -> Result<(), Error> {
        let previous = self.last;
        if let Some(tail) = previous {
            Self::links(slots, tail)?.next = Some(index);
        } else {
            self.first = Some(index);
        }
        Self::record(slots, index)?.state = RouteState::Releasable(ReclaimLinks {
            previous,
            next: None,
        });
        self.last = Some(index);
        Ok(())
    }

    pub(super) fn remove<const P: usize>(
        &mut self,
        slots: &mut [RouteSlot<P>],
        index: RouteIndex,
    ) -> Result<(), Error> {
        let ReclaimLinks { previous, next } = *Self::links(slots, index)?;
        if let Some(previous) = previous {
            Self::links(slots, previous)?.next = next;
        } else {
            debug_assert_eq!(self.first, Some(index));
            self.first = next;
        }
        if let Some(next) = next {
            Self::links(slots, next)?.previous = previous;
        } else {
            debug_assert_eq!(self.last, Some(index));
            self.last = previous;
        }
        Ok(())
    }

    fn record<const P: usize>(
        slots: &mut [RouteSlot<P>],
        index: RouteIndex,
    ) -> Result<&mut RouteRecord<P>, Error> {
        slots
            .get_mut(index.slot())
            .and_then(|slot| slot.record.as_mut())
            .ok_or(Error::StaleGeneration)
    }

    fn links<const P: usize>(
        slots: &mut [RouteSlot<P>],
        index: RouteIndex,
    ) -> Result<&mut ReclaimLinks, Error> {
        match &mut Self::record(slots, index)?.state {
            RouteState::Releasable(links) => Ok(links),
            _ => Err(Error::StaleGeneration),
        }
    }
}
