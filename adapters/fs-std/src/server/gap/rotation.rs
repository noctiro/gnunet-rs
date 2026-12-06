//! Filtered scheduling order without holding a router borrow between offers.

use gnunet_types::Error;

pub(super) struct Rotation<T> {
    previous: Option<T>,
    next_rank: usize,
    remaining: usize,
    count: usize,
}

impl<T: Copy> Rotation<T> {
    pub(super) fn new(cursor: usize, count: usize) -> Self {
        Self {
            previous: None,
            next_rank: cursor.checked_rem(count).unwrap_or(0),
            remaining: count,
            count,
        }
    }

    pub(super) fn next(
        &mut self,
        at_rank: impl FnOnce(usize) -> Option<T>,
        after: impl FnOnce(T) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        // Seek by rank at the start and restart at the first slot on wrap.
        // The intermediate calls only scan the suffix after the last match.
        let item = match self.previous {
            Some(previous) if self.next_rank != 0 => after(previous)?,
            _ => at_rank(self.next_rank),
        }
        .ok_or(Error::StaleGeneration)?;
        self.previous = Some(item);
        self.next_rank += 1;
        if self.next_rank == self.count {
            self.next_rank = 0;
        }
        self.remaining -= 1;
        Ok(Some(item))
    }

    pub(super) const fn next_rank(&self) -> usize {
        self.next_rank
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Rotation};

    #[test]
    fn rotation_preserves_filtered_ranks_and_wraps_once() -> Result<(), Error> {
        let mut order = Rotation::new(5, 3);
        let seek = |rank| [2_usize, 6, 11].get(rank).copied();
        let unexpected = |_| Err(Error::InvalidInput);
        assert_eq!(order.next(seek, unexpected)?, Some(11));
        assert_eq!(order.next_rank(), 0);
        assert_eq!(order.next(seek, unexpected)?, Some(2));
        assert_eq!(order.next_rank(), 1);
        assert_eq!(
            order.next(|_| None, |_| Ok(None)),
            Err(Error::StaleGeneration)
        );
        assert_eq!(order.next_rank(), 1);
        assert_eq!(
            order.next(
                |_| None,
                |previous| {
                    assert_eq!(previous, 2);
                    Ok(Some(6))
                }
            )?,
            Some(6)
        );
        assert_eq!(order.next_rank(), 2);
        assert_eq!(order.next(|_| None, unexpected)?, None);

        let mut empty = Rotation::<usize>::new(5, 0);
        assert_eq!(empty.next(|_| None, unexpected)?, None);
        Ok(())
    }
}
