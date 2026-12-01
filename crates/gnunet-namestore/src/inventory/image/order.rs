//! Packed row positions for label order and, in multi-zone images, serial order.

use super::slots;
use alloc::vec::Vec;
use core::{cmp::Ordering, mem::size_of, ops::Range};
use gnunet_types::Error;

pub(super) enum Order {
    Narrow(Vec<u16>),
    Wide(Vec<u32>),
}

impl Order {
    pub(super) fn new(rows: usize, grouped: bool) -> Result<Self, Error> {
        let capacity = rows
            .checked_mul(1 + usize::from(grouped))
            .ok_or(Error::Overflow)?;
        if u16::try_from(rows.saturating_sub(1)).is_ok() {
            Ok(Self::Narrow(slots(capacity)?))
        } else {
            Ok(Self::Wide(slots(capacity)?))
        }
    }

    pub(super) fn push(&mut self, row: usize) -> Result<(), Error> {
        match self {
            Self::Narrow(positions) => {
                positions.push(u16::try_from(row).map_err(|_| Error::Capacity)?)
            }
            Self::Wide(positions) => {
                positions.push(u32::try_from(row).map_err(|_| Error::Capacity)?)
            }
        }
        Ok(())
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Narrow(positions) => positions.len(),
            Self::Wide(positions) => positions.len(),
        }
    }

    pub(super) fn at(&self, slot: usize) -> usize {
        match self {
            Self::Narrow(positions) => usize::from(positions[slot]),
            Self::Wide(positions) => positions[slot] as usize,
        }
    }

    pub(super) fn sort_labels(&mut self, mut cmp: impl FnMut(usize, usize) -> Ordering) {
        match self {
            Self::Narrow(positions) => positions.sort_unstable_by(|&a, &b| cmp(a.into(), b.into())),
            Self::Wide(positions) => {
                positions.sort_unstable_by(|&a, &b| cmp(a as usize, b as usize))
            }
        }
    }

    pub(super) fn search(
        &self,
        range: Range<usize>,
        mut cmp: impl FnMut(usize) -> Ordering,
    ) -> Option<usize> {
        match self {
            Self::Narrow(positions) => {
                let group = &positions[range];
                let at = group.binary_search_by(|&row| cmp(row.into())).ok()?;
                Some(usize::from(group[at]))
            }
            Self::Wide(positions) => {
                let group = &positions[range];
                let at = group.binary_search_by(|&row| cmp(row as usize)).ok()?;
                Some(group[at] as usize)
            }
        }
    }

    pub(super) fn append_serial_order(&mut self, starts: &[u32]) -> Result<(), Error> {
        match self {
            Self::Narrow(positions) => append_serial(positions, starts),
            Self::Wide(positions) => append_serial(positions, starts),
        }
    }

    pub(super) fn storage_cost(&self) -> Result<usize, Error> {
        match self {
            Self::Narrow(positions) => positions.capacity().checked_mul(size_of::<u16>()),
            Self::Wide(positions) => positions.capacity().checked_mul(size_of::<u32>()),
        }
        .ok_or(Error::Overflow)
    }
}

fn append_serial<T: Copy + Ord>(positions: &mut Vec<T>, starts: &[u32]) -> Result<(), Error> {
    let rows = positions.len();
    positions
        .try_reserve_exact(rows)
        .map_err(|_| Error::Capacity)?;
    positions.extend_from_within(..);
    let by_serial = &mut positions[rows..];
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(rows, |&end| end as usize);
        by_serial[start as usize..end].sort_unstable();
    }
    Ok(())
}

#[cfg(all(test, any(target_pointer_width = "32", target_pointer_width = "64")))]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Both widths must preserve serial order at the largest compact row number."
    )]
    fn both_position_widths_keep_separate_label_and_serial_orders() -> Result<(), Error> {
        for highest in [usize::from(u16::MAX), usize::from(u16::MAX) + 1] {
            let mut order = Order::new(highest + 1, true)?;
            assert_eq!(
                matches!(order, Order::Narrow(_)),
                highest == usize::from(u16::MAX)
            );
            for position in [highest, 0, highest - 1, 1] {
                order.push(position)?;
            }
            order.append_serial_order(&[0, 2])?;
            assert!(
                (0..4)
                    .map(|at| order.at(at))
                    .eq([highest, 0, highest - 1, 1])
            );
            assert!(
                (4..8)
                    .map(|at| order.at(at))
                    .eq([0, highest, 1, highest - 1])
            );
        }
        Ok(())
    }
}
