//! Per-room generational metadata on owned or caller-owned storage.

use crate::{
    Error, Limits,
    slots::{
        Entry, EntryCell,
        bounded::{BoundedTable, EmptyCell},
    },
    state::{EpochRow, MissingRow, OperationRow, SessionRow, SourceRow, Subscription},
};
use core::{fmt, iter, mem::size_of};
use gnunet_types::Error as Fault;

macro_rules! room_cell {
    ($doc:literal, $cell:ident, $row:ty) => {
        #[doc = $doc]
        pub struct $cell(Entry<$row>);

        impl $cell {
            /// An empty cell ready for caller-owned room storage.
            pub const fn empty() -> Self {
                Self(Entry::vacant())
            }
        }

        impl fmt::Debug for $cell {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($cell), "([REDACTED])"))
            }
        }

        impl EmptyCell for $cell {
            fn empty_cell() -> Self {
                Self::empty()
            }
        }

        impl EntryCell<$row> for $cell {
            fn entry(&self) -> &Entry<$row> {
                &self.0
            }

            fn entry_mut(&mut self) -> &mut Entry<$row> {
                &mut self.0
            }
        }
    };
}

room_cell!("One caller-owned room source cell.", SourceCell, SourceRow);
room_cell!(
    "One caller-owned member session cell.",
    SessionCell,
    SessionRow
);
room_cell!("One caller-owned room epoch cell.", EpochCell, EpochRow);
room_cell!(
    "One caller-owned discourse subscription cell.",
    SubscriptionCell,
    Subscription
);
room_cell!(
    "One caller-owned room operation cell.",
    OperationCell,
    OperationRow
);
room_cell!(
    "One caller-owned missing-message cell.",
    MissingCell,
    MissingRow
);

/// Caller-owned cells for the six per-room state tables. Each slice must
/// contain `limits.rooms` times its corresponding per-room limit. A room's
/// slot index selects the same partition each time that slot is admitted.
pub struct RoomTableStorage<'id> {
    sources: &'id mut [SourceCell],
    sessions: &'id mut [SessionCell],
    epochs: &'id mut [EpochCell],
    subscriptions: &'id mut [SubscriptionCell],
    operations: &'id mut [OperationCell],
    missing: &'id mut [MissingCell],
}

impl<'id> RoomTableStorage<'id> {
    /// Supply disjoint backing slices for all per-room state tables.
    pub const fn new(
        sources: &'id mut [SourceCell],
        sessions: &'id mut [SessionCell],
        epochs: &'id mut [EpochCell],
        subscriptions: &'id mut [SubscriptionCell],
        operations: &'id mut [OperationCell],
        missing: &'id mut [MissingCell],
    ) -> Self {
        Self {
            sources,
            sessions,
            epochs,
            subscriptions,
            operations,
            missing,
        }
    }

    pub(crate) fn partitions(self, limits: Limits) -> Result<impl Iterator<Item = Self>, Error> {
        for (len, width) in [
            (self.sources.len(), limits.sources_per_room),
            (self.sessions.len(), limits.sessions_per_room),
            (self.epochs.len(), limits.epochs_per_room),
            (self.subscriptions.len(), limits.subscriptions_per_room),
            (self.operations.len(), limits.operations_per_room),
            (self.missing.len(), limits.missing_per_room),
        ] {
            let expected = limits.rooms.checked_mul(width).ok_or(Fault::Overflow)?;
            if width == 0 || len != expected {
                return Err(Fault::Capacity.into());
            }
        }

        let mut sources = self.sources.chunks_exact_mut(limits.sources_per_room);
        let mut sessions = self.sessions.chunks_exact_mut(limits.sessions_per_room);
        let mut epochs = self.epochs.chunks_exact_mut(limits.epochs_per_room);
        let mut subscriptions = self
            .subscriptions
            .chunks_exact_mut(limits.subscriptions_per_room);
        let mut operations = self.operations.chunks_exact_mut(limits.operations_per_room);
        let mut missing = self.missing.chunks_exact_mut(limits.missing_per_room);
        Ok(iter::from_fn(move || {
            Some(Self::new(
                sources.next()?,
                sessions.next()?,
                epochs.next()?,
                subscriptions.next()?,
                operations.next()?,
                missing.next()?,
            ))
        }))
    }
}

pub(crate) struct RoomTables<'id> {
    pub sources: BoundedTable<'id, SourceRow, SourceCell>,
    pub sessions: BoundedTable<'id, SessionRow, SessionCell>,
    pub epochs: BoundedTable<'id, EpochRow, EpochCell>,
    pub subscriptions: BoundedTable<'id, Subscription, SubscriptionCell>,
    pub operations: BoundedTable<'id, OperationRow, OperationCell>,
    pub missing: BoundedTable<'id, MissingRow, MissingCell>,
}

impl<'id> RoomTables<'id> {
    #[cfg(feature = "alloc")]
    pub fn owned(limits: Limits) -> Self {
        Self {
            sources: BoundedTable::owned(limits.sources_per_room),
            sessions: BoundedTable::owned(limits.sessions_per_room),
            epochs: BoundedTable::owned(limits.epochs_per_room),
            subscriptions: BoundedTable::owned(limits.subscriptions_per_room),
            operations: BoundedTable::owned(limits.operations_per_room),
            missing: BoundedTable::owned(limits.missing_per_room),
        }
    }

    pub fn fixed(partition: RoomTableStorage<'id>) -> Self {
        Self {
            sources: BoundedTable::fixed(partition.sources),
            sessions: BoundedTable::fixed(partition.sessions),
            epochs: BoundedTable::fixed(partition.epochs),
            subscriptions: BoundedTable::fixed(partition.subscriptions),
            operations: BoundedTable::fixed(partition.operations),
            missing: BoundedTable::fixed(partition.missing),
        }
    }

    pub fn into_fixed(self) -> Option<RoomTableStorage<'id>> {
        Some(RoomTableStorage::new(
            self.sources.into_fixed_cells()?,
            self.sessions.into_fixed_cells()?,
            self.epochs.into_fixed_cells()?,
            self.subscriptions.into_fixed_cells()?,
            self.operations.into_fixed_cells()?,
            self.missing.into_fixed_cells()?,
        ))
    }

    /// Bytes in one caller-owned table partition.
    pub fn fixed_bytes(limits: Limits) -> Result<usize, Error> {
        [
            (limits.sources_per_room, size_of::<SourceCell>()),
            (limits.sessions_per_room, size_of::<SessionCell>()),
            (limits.epochs_per_room, size_of::<EpochCell>()),
            (limits.subscriptions_per_room, size_of::<SubscriptionCell>()),
            (limits.operations_per_room, size_of::<OperationCell>()),
            (limits.missing_per_room, size_of::<MissingCell>()),
        ]
        .into_iter()
        .try_fold(0usize, |total, (count, width)| {
            total.checked_add(count.checked_mul(width)?)
        })
        .ok_or_else(|| Fault::Overflow.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SourceRole, storage::RetainedBudget, wire::padding};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert room partition bounds and reuse through the actual tables"
    )]
    fn reclaimed_room_tables_do_not_retain_rows() -> Result<(), Error> {
        let limits = Limits {
            rooms: 2,
            sources_per_room: 2,
            sessions_per_room: 1,
            epochs_per_room: 1,
            subscriptions_per_room: 1,
            operations_per_room: 1,
            missing_per_room: 1,
            ..Limits::default()
        };
        let mut sources = [const { SourceCell::empty() }; 4];
        let mut sessions = [const { SessionCell::empty() }; 2];
        let mut epochs = [const { EpochCell::empty() }; 2];
        let mut subscriptions = [const { SubscriptionCell::empty() }; 2];
        let mut operations = [const { OperationCell::empty() }; 2];
        let mut missing = [const { MissingCell::empty() }; 2];
        let storage = RoomTableStorage::new(
            &mut sources,
            &mut sessions,
            &mut epochs,
            &mut subscriptions,
            &mut operations,
            &mut missing,
        );
        let mut parts = storage.partitions(limits)?;
        let mut room = RoomTables::fixed(parts.next().ok_or(Fault::Conflict)?);
        let other = RoomTables::fixed(parts.next().ok_or(Fault::Conflict)?);
        assert!(parts.next().is_none());
        assert_eq!(room.sources.backed_slots(), 2);
        assert_eq!(
            room.sources.bytes()?
                + room.sessions.bytes()?
                + room.epochs.bytes()?
                + room.subscriptions.bytes()?
                + room.operations.bytes()?
                + room.missing.bytes()?,
            RoomTables::fixed_bytes(limits)?
        );

        let mut used = 0;
        let old = room.sources.admit(
            SourceRow {
                role: SourceRole::Client,
                attached: true,
                padding: padding::Decode::Absent,
                create_written: false,
                public: None,
                member_id: None,
                pending_member_id: None,
                join_required: false,
                join_operation: None,
            },
            &mut RetainedBudget::new(&mut used, 0),
        )?;
        assert!(other.sources.slot_at(old.index).is_none());

        let reclaimed = RoomTables::fixed(room.into_fixed().ok_or(Fault::Conflict)?);
        assert!(reclaimed.sources.slot_at(old.index).is_none());
        assert_eq!(reclaimed.sources.plan_slot()?.key.index, old.index);
        Ok(())
    }
}
