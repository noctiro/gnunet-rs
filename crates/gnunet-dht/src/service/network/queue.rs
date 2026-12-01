//! Ordered rings for rows that leave in either serial or provider order.

use alloc::{collections::VecDeque, vec::Vec};

pub(super) fn serial_index<T>(
    rows: &VecDeque<T>,
    serial: u64,
    key: impl Fn(&T) -> u64,
) -> Option<usize> {
    if key(rows.front()?) == serial {
        return Some(0);
    }
    if rows.back().is_some_and(|row| key(row) == serial) {
        return Some(rows.len() - 1);
    }
    rows.binary_search_by_key(&serial, key).ok()
}

/// Compact a retirement burst in linear time, preserving survivor and removal
/// order. The conversions reuse the same allocation even if the ring wrapped.
pub(super) fn remove_owned<T>(
    rows: &mut VecDeque<T>,
    remove: impl FnMut(&mut T) -> bool,
    release: impl FnMut(T),
) {
    let mut contiguous: Vec<T> = core::mem::take(rows).into();
    contiguous.extract_if(.., remove).for_each(release);
    *rows = contiguous.into();
}
