//! Fallible growth for runtime-bounded allocations.

use alloc::{
    collections::{BinaryHeap, VecDeque},
    vec::Vec,
};
use core::alloc::Layout;
use gnunet_types::Error;

pub(super) const INITIAL_CAPACITY: usize = 4;

/// Validate a maximum capacity against the element's allocation layout.
pub fn validate_array_capacity<T>(limit: usize) -> Result<(), Error> {
    Layout::array::<T>(limit)
        .map(|_| ())
        .map_err(|_| Error::Capacity)
}

fn growth(
    len: usize,
    capacity: usize,
    limit: usize,
    additional: usize,
    floor: usize,
) -> Result<usize, Error> {
    let needed = len
        .checked_add(additional)
        .filter(|&needed| needed <= limit)
        .ok_or(Error::Capacity)?;
    if needed <= capacity {
        return Ok(0);
    }
    Ok(capacity.saturating_mul(2).max(floor).max(needed).min(limit) - len)
}

/// Grow a vector geometrically with fallible allocation and a hard row limit.
/// The row limit is enforced even if an existing allocation is larger.
pub fn try_reserve_bounded<T>(
    rows: &mut Vec<T>,
    limit: usize,
    additional: usize,
) -> Result<(), Error> {
    try_reserve_bounded_with_floor(rows, limit, additional, INITIAL_CAPACITY)
}

pub(super) fn try_reserve_bounded_with_floor<T>(
    rows: &mut Vec<T>,
    limit: usize,
    additional: usize,
    floor: usize,
) -> Result<(), Error> {
    let growth = growth(rows.len(), rows.capacity(), limit, additional, floor)?;
    if growth != 0 {
        rows.try_reserve_exact(growth)
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

/// Grow a deque geometrically with fallible allocation and a hard row limit.
/// The row limit is enforced even if an existing allocation is larger.
pub fn try_reserve_bounded_deque<T>(
    rows: &mut VecDeque<T>,
    limit: usize,
    additional: usize,
) -> Result<(), Error> {
    let growth = growth(
        rows.len(),
        rows.capacity(),
        limit,
        additional,
        INITIAL_CAPACITY,
    )?;
    if growth != 0 {
        rows.try_reserve_exact(growth)
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

/// Grow a heap geometrically with fallible allocation and a hard row limit.
pub fn try_reserve_bounded_heap<T: Ord>(
    rows: &mut BinaryHeap<T>,
    limit: usize,
    additional: usize,
) -> Result<(), Error> {
    let growth = growth(
        rows.len(),
        rows.capacity(),
        limit,
        additional,
        INITIAL_CAPACITY,
    )?;
    if growth != 0 {
        rows.try_reserve_exact(growth)
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

/// Trim a vector when it is at most a quarter full, keeping space for regrowth.
/// If the smaller allocation fails, leave the original vector intact.
pub fn reclaim_sparse<T>(items: &mut Vec<T>) {
    reclaim_sparse_above(items, INITIAL_CAPACITY);
}

/// Trim a sparse vector without shrinking below an owner's reuse floor.
/// This never grows the vector or allocates for an unused owner.
pub fn reclaim_sparse_above<T>(items: &mut Vec<T>, floor: usize) {
    let capacity = items.capacity();
    if capacity <= floor || items.len() > capacity / 4 {
        return;
    }
    let target = (items.len() * 2).max(floor);
    let mut compact = Vec::new();
    if compact.try_reserve_exact(target).is_ok() {
        compact.append(items);
        *items = compact;
    }
}

/// Trim a deque when it is at most a quarter full, preserving FIFO order.
/// A drained oversized deque releases its backing without allocating. If a
/// smaller allocation for live rows fails, the original deque is left intact.
pub fn reclaim_sparse_deque<T>(items: &mut VecDeque<T>) {
    let capacity = items.capacity();
    if capacity <= INITIAL_CAPACITY || items.len() > capacity / 4 {
        return;
    }
    if items.is_empty() {
        *items = VecDeque::new();
        return;
    }
    let mut compact = VecDeque::new();
    let target = (items.len() * 2).max(INITIAL_CAPACITY);
    if compact.try_reserve_exact(target).is_ok() {
        compact.append(items);
        *items = compact;
    }
}
