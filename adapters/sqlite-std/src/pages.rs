use crate::{Error, Fault};
use rusqlite::Transaction;

/// Cap the database file at the pages needed for a byte budget and structural reserve.
///
/// The service sets its budget after schema admission, accounting for records,
/// index overhead and free pages. The rollback journal has its own lifetime.
///
/// # Errors
/// Refuses invalid page sizes or a database already larger than its budget.
pub fn limit_pages(
    tx: &Transaction<'_>,
    data_bytes: usize,
    reserve_pages: usize,
) -> Result<(), Error> {
    const MAX_SQLITE_PAGES: u32 = u32::MAX - 1;
    let failure = |error| Error::sqlite("page-budget", error);
    let size: u32 = tx
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .map_err(failure)?;
    if !size.is_power_of_two() || !(512..=65536).contains(&size) {
        return Err(Error::fault("page-size", Fault::Storage));
    }
    let size = usize::try_from(size).map_err(|_| Error::fault("page-size", Fault::Storage))?;
    let bound = data_bytes.div_ceil(size).saturating_add(reserve_pages);
    let bound = u32::try_from(bound)
        .unwrap_or(MAX_SQLITE_PAGES)
        .clamp(1, MAX_SQLITE_PAGES);
    let accepted: u32 = tx
        .pragma_update_and_check(None, "max_page_count", bound, |row| row.get(0))
        .map_err(failure)?;
    if accepted > bound {
        return Err(Error::fault("page-budget", Fault::Capacity));
    }
    Ok(())
}
