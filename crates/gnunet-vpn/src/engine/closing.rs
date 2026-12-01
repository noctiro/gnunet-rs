//! One optional observation of each transition to Closing; no additional pool.

use super::{Engine, Flow, FlowSlot, IndexedRows, Reference};
use core::{mem, num::NonZeroU32};
use gnunet_types::Error;

type Link = Option<NonZeroU32>;

fn link(row: usize) -> Link {
    NonZeroU32::new((row + 1) as u32)
}

fn index(link: NonZeroU32) -> usize {
    link.get() as usize - 1
}

#[derive(Default)]
pub(super) struct FlowClosures {
    first: Link,
    last: Link,
}

impl FlowClosures {
    pub(super) fn push(
        &mut self,
        rows: &mut IndexedRows<'_, FlowSlot>,
        row: usize,
    ) -> Result<(), Error> {
        let next = link(row);
        let previous = self.last;
        if let Some(last) = previous {
            rows.get_mut(index(last))
                .ok_or(Error::StaleGeneration)?
                .close_notice
                .next = next;
        } else {
            self.first = next;
        }
        self.last = next;
        rows.get_mut(row)
            .ok_or(Error::StaleGeneration)?
            .close_notice
            .previous = previous;
        Ok(())
    }

    pub(super) fn remove(
        &mut self,
        rows: &mut IndexedRows<'_, FlowSlot>,
        row: usize,
    ) -> Result<(), Error> {
        let state = rows.get_mut(row).ok_or(Error::StaleGeneration)?;
        let links = mem::take(&mut state.close_notice);
        if let Some(previous) = links.previous {
            rows.get_mut(index(previous))
                .ok_or(Error::StaleGeneration)?
                .close_notice
                .next = links.next;
        } else if self.first == link(row) {
            self.first = links.next;
        } else {
            return Ok(());
        }
        if let Some(next) = links.next {
            rows.get_mut(index(next))
                .ok_or(Error::StaleGeneration)?
                .close_notice
                .previous = links.previous;
        } else {
            self.last = links.previous;
        }
        Ok(())
    }
}

impl<'id> Engine<'id, '_, '_> {
    /// Take the next unobserved transition to closing in transition order.
    /// Taking the notice leaves all flow data and original retirement debt.
    /// Retiring a flow removes its notice if it has not been taken.
    pub fn take_flow_close_notice(&mut self) -> Result<Option<Flow<'id>>, Error> {
        let Some(row) = self.closures.first.map(index) else {
            return Ok(None);
        };
        let serial = self
            .store
            .flows
            .get(row)
            .ok_or(Error::StaleGeneration)?
            .serial;
        self.closures.remove(&mut self.store.flows, row)?;
        Ok(Some(self.flow(Reference { row, serial })))
    }
}
