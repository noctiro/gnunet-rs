//! Reserve heap growth while the published storage remains untouched.

use super::{add, reserve};
use alloc::vec::Vec;
use core::mem::size_of;
use gnunet_types::Error;

pub(super) const MIN_GROWTH: usize = 4;

pub(super) fn table_bytes<T>(len: usize) -> Result<usize, Error> {
    len.checked_mul(size_of::<T>()).ok_or(Error::Overflow)
}

pub(super) fn minimum<T>(live: &Vec<T>, additional: usize) -> Result<usize, Error> {
    let len = add(live.len(), additional)?;
    if len > live.capacity() {
        table_bytes::<T>(len)
    } else {
        Ok(0)
    }
}

pub(super) fn growth<T>(
    live: &Vec<T>,
    additional: usize,
    limit: usize,
    spare: &mut usize,
) -> Result<Vec<T>, Error> {
    let needed = add(live.len(), additional)?;
    let mut extra = Vec::new();
    if needed <= live.capacity() {
        return Ok(extra);
    }
    if needed > limit {
        return Err(Error::Capacity);
    }
    let target = growth_target(live.capacity(), needed, limit);
    reserve_with_spare(&mut extra, needed, target, spare)?;
    Ok(extra)
}

pub(super) fn reserve_staging<T>(
    values: &mut Vec<T>,
    needed: usize,
    limit: usize,
    spare: &mut usize,
) -> Result<(), Error> {
    if needed > values.capacity() {
        let preferred = growth_target(values.capacity(), needed, limit);
        reserve_with_spare(values, needed, preferred, spare)?;
    }
    Ok(())
}

fn growth_target(current: usize, needed: usize, limit: usize) -> usize {
    needed.max(current.saturating_mul(2).max(MIN_GROWTH).min(limit))
}

fn reserve_with_spare<T>(
    values: &mut Vec<T>,
    needed: usize,
    target: usize,
    spare: &mut usize,
) -> Result<(), Error> {
    // The caller budgeted every minimum before distributing spare capacity.
    let cap = if table_bytes::<T>(target - needed)? <= *spare {
        target
    } else {
        needed
    };
    reserve(values, cap - values.len())?;
    *spare = spare
        .checked_sub(table_bytes::<T>(values.capacity() - needed)?)
        .ok_or(Error::Capacity)?;
    Ok(())
}

pub(super) fn install<T>(mut storage: Vec<T>, live: &mut Vec<T>) {
    if storage.capacity() != 0 {
        storage.append(live);
        *live = storage;
    }
}
