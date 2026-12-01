//! An allocation-free successor index over vacant slots in a stable table.

const WORD_BITS: usize = u32::BITS as usize;

/// Bitmap storage embedded in a table row. A cell can describe other rows.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cell(u32);

impl Cell {
    /// Storage for a row before it joins an index.
    pub const EMPTY: Self = Self(0);
}

#[derive(Clone, Copy)]
struct Layer {
    offset: usize,
    bits: usize,
}

impl Layer {
    fn words(self) -> usize {
        self.bits.div_ceil(WORD_BITS)
    }

    fn parent(self) -> Option<Self> {
        let words = self.words();
        (words > 1).then_some(Self {
            offset: self.offset + words,
            bits: words,
        })
    }
}

/// A bitmap with one summary bit per nonempty word at each higher layer.
///
/// The layers share the original table's cells. Keep the same row order and
/// cells for the index's lifetime, including when the row's value is removed.
#[derive(Debug)]
pub struct Vacancies {
    len: usize,
}

impl Vacancies {
    /// Index a table whose slots are all vacant.
    #[must_use]
    pub fn new<T>(rows: &mut [T], cell: impl Fn(&mut T) -> &mut Cell) -> Self {
        let index = Self { len: rows.len() };
        let mut layer = index.base();
        while layer.bits != 0 {
            let words = &mut rows[layer.offset..layer.offset + layer.words()];
            for (word, row) in words.iter_mut().enumerate() {
                let bits = (layer.bits - word * WORD_BITS).min(WORD_BITS);
                cell(row).0 = u32::MAX >> (WORD_BITS - bits);
            }
            let Some(parent) = layer.parent() else { break };
            layer = parent;
        }
        index
    }

    const fn base(&self) -> Layer {
        Layer {
            offset: 0,
            bits: self.len,
        }
    }

    /// Find the lowest vacant row at or above `start` without occupying it.
    ///
    /// # Panics
    /// Panics if the supplied rows do not contain the index's cells.
    #[must_use]
    pub fn first_at_or_after<T>(
        &self,
        rows: &[T],
        start: usize,
        cell: impl Fn(&T) -> &Cell,
    ) -> Option<usize> {
        debug_assert_eq!(rows.len(), self.len, "vacancy table changed length");
        first(rows, self.base(), start, &cell)
    }

    /// Mark a vacant row occupied after its value has been retained.
    ///
    /// # Panics
    /// Panics if `row` is outside the table or the supplied cells do not belong
    /// to this index. Debug builds also check that the row was vacant.
    pub fn occupy<T>(&mut self, rows: &mut [T], row: usize, cell: impl Fn(&mut T) -> &mut Cell) {
        self.set(rows, row, cell, false);
    }

    /// Mark an occupied row vacant once its value has been released.
    ///
    /// # Panics
    /// Panics if `row` is outside the table or the supplied cells do not belong
    /// to this index. Debug builds also check that the row was occupied.
    pub fn release<T>(&mut self, rows: &mut [T], row: usize, cell: impl Fn(&mut T) -> &mut Cell) {
        self.set(rows, row, cell, true);
    }

    fn set<T>(
        &self,
        rows: &mut [T],
        slot: usize,
        cell: impl Fn(&mut T) -> &mut Cell,
        vacant: bool,
    ) {
        debug_assert_eq!(rows.len(), self.len, "vacancy table changed length");
        assert!(slot < self.len, "vacancy row {slot} is outside the table");
        let mut layer = self.base();
        let mut bit = slot;
        loop {
            let word = bit / WORD_BITS;
            let mask = 1 << (bit % WORD_BITS);
            let bits = &mut cell(&mut rows[layer.offset + word]).0;
            debug_assert_eq!(*bits & mask == 0, vacant, "vacancy bit did not change");
            let was_empty = *bits == 0;
            if vacant {
                *bits |= mask;
            } else {
                *bits &= !mask;
            }
            if was_empty == (*bits == 0) {
                break;
            }
            let Some(parent) = layer.parent() else { break };
            layer = parent;
            bit = word;
        }
    }
}

fn first<T>(rows: &[T], layer: Layer, start: usize, cell: &impl Fn(&T) -> &Cell) -> Option<usize> {
    if start >= layer.bits {
        return None;
    }
    let word = start / WORD_BITS;
    let mask = u32::MAX << (start % WORD_BITS);
    let bits = cell(&rows[layer.offset + word]).0 & mask;
    if bits != 0 {
        return Some(word * WORD_BITS + bits.trailing_zeros() as usize);
    }
    // Ask the summary for the next nonempty word, bypassing full ranges.
    let word = first(rows, layer.parent()?, word + 1, cell)?;
    let bits = cell(&rows[layer.offset + word]).0;
    debug_assert_ne!(bits, 0, "summary pointed to an empty vacancy word");
    Some(word * WORD_BITS + bits.trailing_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::{Cell, Vacancies, WORD_BITS};

    #[test]
    fn vacancies_cross_full_words_and_ignore_padding() {
        let last = 2 * WORD_BITS * WORD_BITS;
        let mut rows = [Cell::EMPTY; 2 * WORD_BITS * WORD_BITS + 1];
        let mut index = Vacancies::new(&mut rows, |cell| cell);
        let first = |index: &Vacancies, rows: &[Cell], start| {
            index.first_at_or_after(rows, start, |cell| cell)
        };
        assert_eq!(first(&index, &rows, last), Some(last));
        assert_eq!(first(&index, &rows, last + 1), None);

        for row in 0..last {
            index.occupy(&mut rows, row, |cell| cell);
        }
        assert_eq!(first(&index, &rows, 1), Some(last));
        index.occupy(&mut rows, last, |cell| cell);
        assert_eq!(first(&index, &rows, 0), None);

        let distant = WORD_BITS * WORD_BITS + 1;
        index.release(&mut rows, distant, |cell| cell);
        index.release(&mut rows, WORD_BITS, |cell| cell);
        assert_eq!(first(&index, &rows, 0), Some(WORD_BITS));
        assert_eq!(first(&index, &rows, WORD_BITS + 1), Some(distant));
        assert_eq!(first(&index, &rows, distant + 1), None);
        assert_eq!(first(&index, &rows, 0), Some(WORD_BITS));
    }
}
