//! Staged output owns payloads before the host can see their receipt IDs.

use super::super::{
    PROBE_EFFECTS,
    storage::{reserve_staging, table_bytes},
};
use super::{Action, NonZeroU64, Vec, add, bytes};
use gnunet_types::Error;

struct Staged<'i> {
    serial: NonZeroU64,
    action: Action<'i>,
}

#[expect(
    clippy::large_enum_variant,
    reason = "the common probe triplet stays on the stack"
)]
enum Rows<'i> {
    Inline {
        len: usize,
        actions: [Option<Staged<'i>>; PROBE_EFFECTS],
    },
    Heap(Vec<Staged<'i>>),
}

impl Default for Rows<'_> {
    fn default() -> Self {
        Self::Inline {
            len: 0,
            actions: [const { None }; PROBE_EFFECTS],
        }
    }
}

#[derive(Default)]
pub(in crate::service) struct Batch<'i> {
    rows: Rows<'i>,
    payload_bytes: usize,
    closings: usize,
}

impl<'i> Batch<'i> {
    pub(in crate::service) fn len(&self) -> usize {
        match &self.rows {
            Rows::Inline { len, .. } => *len,
            Rows::Heap(rows) => rows.len(),
        }
    }

    pub(in crate::service) fn growth_bytes(&self, additional: usize) -> Result<usize, Error> {
        let needed = add(self.len(), additional)?;
        let new = match &self.rows {
            Rows::Inline { .. } if needed <= PROBE_EFFECTS => 0,
            Rows::Inline { .. } => needed,
            Rows::Heap(rows) => needed.saturating_sub(rows.capacity()),
        };
        table_bytes::<Staged<'i>>(new)
    }

    pub(in crate::service) const fn closings(&self) -> usize {
        self.closings
    }

    pub(in crate::service) fn bytes(&self) -> Result<usize, Error> {
        let heap = match &self.rows {
            Rows::Inline { .. } => 0,
            Rows::Heap(rows) => bytes(rows)?,
        };
        add(heap, self.payload_bytes)
    }

    pub(in crate::service) fn reserve_staging(
        &mut self,
        needed: usize,
        limit: usize,
        spare: &mut usize,
    ) -> Result<(), Error> {
        match &mut self.rows {
            Rows::Inline { .. } if needed <= PROBE_EFFECTS => Ok(()),
            Rows::Inline { actions, .. } => {
                let mut rows = Vec::new();
                reserve_staging(&mut rows, needed, limit, spare)?;
                rows.extend(actions.iter_mut().filter_map(Option::take));
                self.rows = Rows::Heap(rows);
                Ok(())
            }
            Rows::Heap(rows) => reserve_staging(rows, needed, limit, spare),
        }
    }

    pub(in crate::service) fn push(&mut self, serial: NonZeroU64, action: Action<'i>) {
        self.payload_bytes += action.payload_bytes();
        self.closings += usize::from(super::Closing::from_action(&action).is_some());
        let staged = Staged { serial, action };
        match &mut self.rows {
            Rows::Inline { len, actions } => {
                actions[*len] = Some(staged);
                *len += 1;
            }
            Rows::Heap(rows) => {
                debug_assert!(rows.len() < rows.capacity());
                rows.push(staged);
            }
        }
    }

    pub(super) fn publish(self, mut receive: impl FnMut(NonZeroU64, Action<'i>)) {
        match self.rows {
            Rows::Inline { actions, .. } => {
                for staged in actions.into_iter().flatten() {
                    receive(staged.serial, staged.action);
                }
            }
            Rows::Heap(rows) => {
                for staged in rows {
                    receive(staged.serial, staged.action);
                }
            }
        }
    }
}
