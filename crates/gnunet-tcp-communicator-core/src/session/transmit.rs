//! Contiguous transmit backing for unread ciphertext and at most one staged BOX.
use crate::{session::CIPHERTEXT_CAPACITY, storage::Storage, wire};
use gnunet_types::Error;
use zeroize::Zeroize;

const TOTAL_CAPACITY: usize = CIPHERTEXT_CAPACITY + wire::MAX_RECORD;
pub(super) type TransmitStorage<'a> = Storage<'a, u8, TOTAL_CAPACITY>;

pub(super) struct Transmit<'a> {
    storage: TransmitStorage<'a>,
    // start..ciphertext_end is writable; ciphertext_end..end is the staged BOX.
    start: usize,
    ciphertext_end: usize,
    end: usize,
}

impl<'a> Transmit<'a> {
    pub(super) fn new(mut storage: TransmitStorage<'a>, initial: &[u8]) -> Self {
        storage[..initial.len()].copy_from_slice(initial);
        Self {
            storage,
            start: 0,
            ciphertext_end: initial.len(),
            end: initial.len(),
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.end - self.start
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub(super) const fn ciphertext_len(&self) -> usize {
        self.ciphertext_end - self.start
    }

    pub(super) fn remaining_ciphertext_capacity(&self) -> usize {
        self.storage.limit().min(CIPHERTEXT_CAPACITY) - self.ciphertext_len()
    }

    pub(super) const fn has_staged(&self) -> bool {
        self.ciphertext_end < self.end
    }

    pub(super) fn pending(&self) -> &[u8] {
        &self.storage[self.start..self.ciphertext_end]
    }

    /// Reserve the complete BOX before preparing it or advancing its MAC.
    pub(super) fn stage(
        &mut self,
        size: usize,
        prepare: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.has_staged() || size > self.storage.limit().min(TOTAL_CAPACITY) - self.len() {
            return Err(Error::WouldBlock);
        }
        self.write_tail(size, prepare)
    }

    /// Seal the tail in place once the ciphertext window can include the BOX.
    pub(super) fn encrypt_staged(
        &mut self,
        encrypt: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let size = self.end - self.ciphertext_end;
        if size == 0 || size > self.remaining_ciphertext_capacity() {
            return Ok(0);
        }
        encrypt(&mut self.storage[self.ciphertext_end..self.end])?;
        self.ciphertext_end = self.end;
        Ok(size)
    }

    pub(super) fn append(&mut self, record: &[u8]) -> Result<(), Error> {
        self.append_with(record.len(), |tail| {
            tail.copy_from_slice(record);
            Ok(())
        })
    }

    pub(super) fn append_with(
        &mut self,
        size: usize,
        prepare: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.has_staged() {
            return Err(Error::Conflict);
        }
        if size > self.remaining_ciphertext_capacity() {
            return Err(Error::Capacity);
        }
        self.write_tail(size, prepare)?;
        self.ciphertext_end = self.end;
        Ok(())
    }

    fn write_tail(
        &mut self,
        size: usize,
        prepare: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let required = self.len() + size;
        // Grow the window and the spill separately so a short staged tail
        // beyond a full window does not reserve room for a maximum BOX.
        let spill = required.saturating_sub(CIPHERTEXT_CAPACITY);
        let limit = if spill == 0 {
            CIPHERTEXT_CAPACITY
        } else {
            CIPHERTEXT_CAPACITY + spill.next_power_of_two().min(wire::MAX_RECORD)
        };
        self.storage.ensure_len_up_to(required, limit)?;
        if size > self.storage.len() - self.end {
            let len = self.len();
            self.storage.copy_within(self.start..self.end, 0);
            self.storage[self.start.max(len)..self.end].zeroize();
            self.ciphertext_end -= self.start;
            self.start = 0;
            self.end = len;
        }
        let end = self.end + size;
        let tail = &mut self.storage[self.end..end];
        if let Err(error) = prepare(tail) {
            tail.zeroize();
            return Err(error);
        }
        self.end = end;
        Ok(())
    }

    pub(super) fn consume(&mut self, count: usize) {
        let start = self.start + count;
        debug_assert!(
            start <= self.ciphertext_end,
            "native write exceeds ciphertext window"
        );
        self.storage[self.start..start].zeroize();
        self.start = start;
        if self.is_empty() {
            self.reset();
        }
    }

    pub(super) fn discard_staged(&mut self) {
        self.storage[self.ciphertext_end..self.end].zeroize();
        self.end = self.ciphertext_end;
        if self.is_empty() {
            self.reset();
        }
    }

    pub(super) fn clear(&mut self) {
        self.storage[self.start..self.end].zeroize();
        self.reset();
    }

    fn reset(&mut self) {
        self.start = 0;
        self.ciphertext_end = 0;
        self.end = 0;
    }

    pub(super) fn take_storage(&mut self) -> TransmitStorage<'a> {
        self.clear();
        core::mem::take(&mut self.storage)
    }

    pub(super) fn trim_idle_storage(&mut self) {
        if self.is_empty() {
            self.storage.trim_erased();
        }
    }
}

impl Drop for Transmit<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "alloc")]
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check idle storage and original partial and staged ciphertext"
    )]
    fn idle_transmit_releases_large_storage_only_after_the_last_byte() -> Result<(), Error> {
        let mut tx = Transmit::new(Storage::growable(), &[]);
        tx.append_with(CIPHERTEXT_CAPACITY, |bytes| {
            bytes.fill(0x55);
            Ok(())
        })?;
        tx.stage(wire::MAX_RECORD, |bytes| {
            bytes.fill(0xa5);
            Ok(())
        })?;
        let original = tx.pending().as_ptr();
        tx.consume(CIPHERTEXT_CAPACITY - 1);
        tx.trim_idle_storage();
        assert_eq!(tx.pending(), &[0x55]);
        assert_eq!(
            tx.pending().as_ptr(),
            original.wrapping_add(CIPHERTEXT_CAPACITY - 1)
        );

        tx.consume(1);
        tx.trim_idle_storage();
        assert_eq!(
            tx.encrypt_staged(|bytes| {
                assert_eq!(bytes.as_ptr(), original.wrapping_add(CIPHERTEXT_CAPACITY));
                assert!(bytes.iter().all(|&byte| byte == 0xa5));
                bytes.fill(0x3c);
                Ok(())
            })?,
            wire::MAX_RECORD
        );
        assert!(tx.pending().iter().all(|&byte| byte == 0x3c));
        tx.consume(wire::MAX_RECORD);
        assert!(matches!(&tx.storage, Storage::Owned(bytes) if bytes.capacity() == TOTAL_CAPACITY));
        tx.trim_idle_storage();
        assert!(matches!(&tx.storage, Storage::Owned(bytes) if bytes.capacity() == 0));

        tx.append(b"short record")?;
        assert_eq!(tx.pending(), b"short record");
        let original = tx.pending().as_ptr();
        tx.consume(b"short record".len());
        tx.trim_idle_storage();
        assert!(!tx.storage.is_empty());
        assert_eq!(tx.storage.as_ptr(), original);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check exact storage positions before and after a short native write"
    )]
    fn short_writes_keep_the_tail_in_place_until_append_needs_space() -> Result<(), Error> {
        let mut bytes = [0; 12];
        let mut tx = Transmit::new(Storage::Borrowed(&mut bytes), b"abcdefgh");
        let original = tx.pending().as_ptr();
        tx.consume(3);
        tx.consume(2);
        assert_eq!(tx.pending(), b"fgh");
        assert_eq!(tx.pending().as_ptr(), original.wrapping_add(5));

        assert_eq!(
            tx.append_with(6, |tail| {
                tail.copy_from_slice(b"secret");
                Err(Error::Closed)
            }),
            Err(Error::Closed)
        );
        assert_eq!(tx.pending(), b"fgh");
        assert!(tx.storage[3..].iter().all(|byte| *byte == 0));
        tx.append(b"ijklmn")?;
        assert_eq!(tx.pending(), b"fghijklmn");
        tx.consume(9);
        assert!(tx.is_empty());
        assert!(tx.storage.iter().all(|byte| *byte == 0));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Verify the BOX uses its original address and that retirement erases it"
    )]
    fn sealing_reuses_the_staged_tail_and_retirement_erases_it() -> Result<(), Error> {
        let mut bytes = [0; 12];
        let base = bytes.as_ptr();
        {
            let mut tx = Transmit::new(Storage::Borrowed(&mut bytes), b"head");
            tx.stage(4, |tail| {
                tail.copy_from_slice(b"tail");
                Ok(())
            })?;
            assert_eq!(tx.pending(), b"head");
            tx.consume(4);
            assert!(tx.pending().is_empty());
            assert_eq!(
                tx.encrypt_staged(|tail| {
                    assert_eq!(tail.as_ptr(), base.wrapping_add(4));
                    assert_eq!(tail, b"tail");
                    tail.copy_from_slice(b"TAIL");
                    Ok(())
                })?,
                4
            );
            assert_eq!(tx.pending(), b"TAIL");
            assert_eq!(tx.pending().as_ptr(), base.wrapping_add(4));
            tx.stage(4, |tail| {
                tail.copy_from_slice(b"next");
                Ok(())
            })?;
            tx.discard_staged();
            assert_eq!(tx.pending(), b"TAIL");
            assert_eq!(&tx.storage[8..], &[0; 4]);
        }
        assert_eq!(bytes, [0; 12]);
        Ok(())
    }
}
