//! Fallible growth for bounded Actor row tables.
use gnunet_types::Error;
use std::alloc::Layout;

pub(super) fn empty<T>(limit: usize) -> Result<Vec<T>, Error> {
    Layout::array::<T>(limit).map_err(|_| Error::Capacity)?;
    Ok(Vec::new())
}

pub(super) fn reserve<T>(rows: &mut Vec<T>, limit: usize) -> Result<(), Error> {
    if rows.len() >= limit {
        return Err(Error::Capacity);
    }
    if rows.len() == rows.capacity() {
        let next = rows.capacity().saturating_mul(2).max(4).min(limit);
        rows.try_reserve_exact(next - rows.len())
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}
