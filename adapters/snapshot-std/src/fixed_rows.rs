//! Fixed-width public catalogs backed by their canonical snapshot bytes.

use crate::backend::Body;
use gnunet_types::Error;
use std::{
    fmt, ptr,
    sync::{Arc, Weak},
};
use zeroize::Zeroizing;

/// One row to insert or replace in the current image.
#[derive(Clone, Copy, Debug)]
pub enum RowEdit<const ROW: usize> {
    /// Insert a row before `index` (or append at the row count).
    Insert {
        /// Position in the current row sequence.
        index: usize,
        /// Complete encoded row.
        row: [u8; ROW],
    },
    /// Replace the row already at `index`.
    Replace {
        /// Position of the existing row.
        index: usize,
        /// Complete encoded row.
        row: [u8; ROW],
    },
}

#[derive(Clone, Copy, Debug)]
struct Patch<const ROW: usize> {
    start: usize,
    end: usize,
    row: [u8; ROW],
}

/// An edit bound to its source image, to be applied after its commit succeeds.
#[must_use]
#[derive(Debug)]
pub struct Update<const HEADER: usize, const ROW: usize> {
    source: Weak<Zeroizing<Vec<u8>>>,
    header: [u8; HEADER],
    patch: Option<Patch<ROW>>,
    len: usize,
}

/// One validated header and its fixed-width public rows. The caller owns format
/// checks, ordering, durable receipts and authority over the catalog.
pub struct Image<const HEADER: usize, const ROW: usize> {
    bytes: Arc<Zeroizing<Vec<u8>>>,
    limit: usize,
}

impl<const HEADER: usize, const ROW: usize> fmt::Debug for Image<HEADER, ROW> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Image")
            .field("body_bytes", &self.bytes.len())
            .field("limit", &self.limit)
            .finish()
    }
}

impl<const HEADER: usize, const ROW: usize> Image<HEADER, ROW> {
    /// Calculate the encoded size, returning `None` for overflow or zero-width rows.
    #[must_use]
    pub fn encoded_len(rows: usize) -> Option<usize> {
        if ROW == 0 {
            return None;
        }
        rows.checked_mul(ROW)?.checked_add(HEADER)
    }

    /// Create an image containing just the header.
    ///
    /// # Errors
    /// Returns an error on an invalid width, insufficient limit or allocation failure.
    pub fn empty(header: [u8; HEADER], limit: usize) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(HEADER)
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(&header);
        Self::from_bytes(bytes, limit)
    }

    /// Adopt the recovered bytes without copying their rows.
    ///
    /// # Errors
    /// Refuses an incomplete header, partial row, invalid width or exceeded limit.
    pub fn from_bytes(bytes: Zeroizing<Vec<u8>>, limit: usize) -> Result<Self, Error> {
        let rows = bytes.len().checked_sub(HEADER).ok_or(Error::Malformed)?;
        if ROW == 0 || !rows.is_multiple_of(ROW) {
            return Err(Error::Malformed);
        }
        if bytes.len() > limit {
            return Err(Error::Capacity);
        }
        Ok(Self {
            bytes: Arc::new(bytes),
            limit,
        })
    }

    /// Borrow the committed rows without decoding them.
    #[must_use]
    pub fn rows(&self) -> &[[u8; ROW]] {
        self.bytes[HEADER..].as_chunks().0
    }

    /// Whether a distinct row fits under the configured limit.
    #[must_use]
    pub fn can_insert(&self) -> bool {
        self.limit - self.bytes.len() >= ROW
    }

    /// Plan an edit against the committed header and row count, then reserve
    /// any growth. The body streams from the shared image. The planner edits a
    /// local header copy; the image does not change until [`Self::install`].
    /// Discard the body and update to abandon an unadmitted edit.
    ///
    /// # Errors
    /// Refuses a second open edit, an invalid row index or growth beyond capacity.
    /// Returns planner errors before reserving storage.
    pub fn prepare(
        &mut self,
        plan: impl FnOnce(&mut [u8; HEADER], usize) -> Result<Option<RowEdit<ROW>>, Error>,
    ) -> Result<(Body, Update<HEADER, ROW>), Error> {
        let bytes = Arc::get_mut(&mut self.bytes).ok_or(Error::Conflict)?;
        let mut header = *bytes.first_chunk().ok_or(Error::Malformed)?;
        let original_len = bytes.len();
        let edit = plan(&mut header, (original_len - HEADER) / ROW)?;
        let mut len = original_len;
        let patch = if let Some(edit) = edit {
            let (index, replaced, row) = match edit {
                RowEdit::Insert { index, row } => (index, 0, row),
                RowEdit::Replace { index, row } => (index, ROW, row),
            };
            let start = Self::encoded_len(index).ok_or(Error::Overflow)?;
            let end = start.checked_add(replaced).ok_or(Error::Overflow)?;
            if end > original_len {
                return Err(Error::Stale);
            }
            len = original_len
                .checked_add(ROW - replaced)
                .ok_or(Error::Overflow)?;
            if len > self.limit {
                return Err(Error::Capacity);
            }
            if len > bytes.capacity() {
                let capacity = bytes.capacity().saturating_mul(2).max(len).min(self.limit);
                bytes
                    .try_reserve_exact(capacity - original_len)
                    .map_err(|_| Error::Capacity)?;
            }
            Some(Patch { start, end, row })
        } else {
            None
        };
        let committed = self.bytes.clone();
        let body = Body::encoded(len, move |out| {
            out.write_all(&header)?;
            if let Some(edit) = patch {
                out.write_all(&committed[HEADER..edit.start])?;
                out.write_all(&edit.row)?;
                out.write_all(&committed[edit.end..])
            } else {
                out.write_all(&committed[HEADER..])
            }
        });
        let update = Update {
            source: Arc::downgrade(&self.bytes),
            header,
            patch,
            len,
        };
        Ok((body, update))
    }

    /// Install the prepared edit after the caller verifies its successful commit.
    /// Insertion moves only the tail; replacement writes just the row and header.
    ///
    /// # Errors
    /// Refuses an update from another image or whose body is still in use.
    pub fn install(&mut self, update: Update<HEADER, ROW>) -> Result<(), Error> {
        let Update {
            source,
            header,
            patch,
            len,
        } = update;
        if !ptr::eq(source.as_ptr(), Arc::as_ptr(&self.bytes)) {
            return Err(Error::Stale);
        }
        // The weak reference also prevents another prepare after the worker
        // drops its body but before the caller has consumed the update.
        drop(source);
        let bytes = Arc::get_mut(&mut self.bytes).ok_or(Error::Conflict)?;
        if let Some(edit) = patch {
            if edit.start == edit.end {
                let original_len = bytes.len();
                if len > bytes.capacity() {
                    return Err(Error::Capacity);
                }
                bytes.resize(len, 0);
                bytes.copy_within(edit.start..original_len, edit.start + ROW);
            }
            bytes[edit.start..edit.start + ROW].copy_from_slice(&edit.row);
        }
        bytes[..HEADER].copy_from_slice(&header);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_row_change_together_only_after_install() -> Result<(), Error> {
        let mut image = Image::<1, 2>::empty([0], 3)?;
        let (body, update) = image.prepare(|header, rows| {
            header[0] = 1;
            Ok(Some(RowEdit::Insert {
                index: rows,
                row: [1, 2],
            }))
        })?;
        drop(body);
        assert_eq!(image.prepare(|_, _| Ok(None)).err(), Some(Error::Conflict));
        drop(update);
        assert!(image.rows().is_empty());

        let failure = image.prepare(|header, rows| {
            assert_eq!((*header, rows), ([0], 0));
            header[0] = 2;
            Err(Error::Stale)
        });
        assert_eq!(failure.err(), Some(Error::Stale));

        let (body, update) = image.prepare(|header, rows| {
            assert_eq!((*header, rows), ([0], 0));
            header[0] = 3;
            Ok(Some(RowEdit::Insert {
                index: rows,
                row: [3, 4],
            }))
        })?;
        drop(body);
        image.install(update)?;
        assert_eq!(image.rows(), &[[3, 4]]);
        let _unchanged = image.prepare(|header, rows| {
            assert_eq!((*header, rows), ([3], 1));
            Ok(None)
        })?;
        Ok(())
    }
}
