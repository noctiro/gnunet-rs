//! Bounded, sorted whole-block digests for one FS query.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::cmp::Ordering;
use gnunet_types::Error;
use gnunet_wire::official::fs::MAX_SEEN_HASHES;

type Digest = [u8; 64];

pub(super) enum Seen<'a> {
    Borrowed {
        entries: &'a mut [Digest],
        len: usize,
    },
    #[cfg(feature = "alloc")]
    Owned { entries: Vec<Digest>, limit: usize },
}

impl<'a> Seen<'a> {
    pub(super) const fn borrowed(entries: &'a mut [Digest]) -> Self {
        Self::Borrowed { entries, len: 0 }
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn lazy(limit: usize) -> Self {
        Self::Owned {
            entries: Vec::new(),
            limit,
        }
    }

    pub(super) fn as_slice(&self) -> &[Digest] {
        match self {
            Self::Borrowed { entries, len } => &entries[..*len],
            #[cfg(feature = "alloc")]
            Self::Owned { entries, .. } => entries,
        }
    }

    fn limit(&self) -> usize {
        match self {
            Self::Borrowed { entries, .. } => entries.len(),
            #[cfg(feature = "alloc")]
            Self::Owned { limit, .. } => *limit,
        }
    }

    pub(super) fn contains(&self, digest: &Digest) -> bool {
        self.as_slice().binary_search(digest).is_ok()
    }

    #[inline]
    pub(super) fn extend(&mut self, input: &[Digest]) -> Result<(), Error> {
        match input {
            [] => Ok(()),
            [digest] => self.extend_one(digest),
            _ => self.extend_batch(input),
        }
    }

    fn extend_one(&mut self, digest: &Digest) -> Result<(), Error> {
        let Err(index) = self.as_slice().binary_search(digest) else {
            return Ok(());
        };
        self.reserve(1)?;
        self.insert_at_reserved(index, *digest)
    }

    #[inline(never)] // Keep batch preparation out of empty and single-digest requests.
    fn extend_batch(&mut self, input: &[Digest]) -> Result<(), Error> {
        let first = &input[0];
        if input[1..].iter().all(|digest| digest == first) {
            return self.extend_one(first);
        }
        if self.as_slice().len() == self.limit() {
            // With no writable slots only already retained digests can succeed.
            return input
                .iter()
                .all(|digest| self.contains(digest))
                .then_some(())
                .ok_or(Error::Capacity);
        }
        if input.is_sorted() {
            self.extend_ordered(input.iter())
        } else {
            self.extend_unordered(input)
        }
    }

    #[inline(never)] // Keep the frame-sized scratch off the ordered path.
    fn extend_unordered(&mut self, input: &[Digest]) -> Result<(), Error> {
        // Sort frame-local positions, keeping the original digests borrowed.
        // Scratch space is bounded by one wire frame even across continuations.
        let mut positions = [0_u16; MAX_SEEN_HASHES];
        let positions = positions.get_mut(..input.len()).ok_or(Error::TooLarge)?;
        let count = u16::try_from(positions.len()).map_err(|_| Error::TooLarge)?;
        for (slot, index) in positions.iter_mut().zip(0..count) {
            *slot = index;
        }
        let at = |index: u16| &input[usize::from(index)];
        positions.sort_unstable_by(|&left, &right| at(left).cmp(at(right)));
        self.extend_ordered(positions.iter().copied().map(at))
    }

    fn extend_ordered<'input>(
        &mut self,
        ordered: impl DoubleEndedIterator<Item = &'input Digest> + Clone,
    ) -> Result<(), Error> {
        // Count the exact union before touching retained entries or growing an
        // owned buffer. A rejected continuation leaves the original query live.
        let original = self.as_slice().len();
        let mut retained = self.as_slice();
        let remaining = self.limit() - original;
        let mut additions = 0;
        for digest in distinct(ordered.clone()) {
            retained = match locate(retained, digest) {
                Ok(index) => &retained[index + 1..],
                Err(index) => {
                    if additions == remaining {
                        return Err(Error::Capacity);
                    }
                    additions += 1;
                    &retained[index..]
                }
            };
        }
        if additions == 0 {
            return Ok(());
        }
        self.reserve(additions)?;
        let total = original + additions;
        let entries = match self {
            Self::Borrowed { entries, len } => {
                *len = total;
                &mut entries[..total]
            }
            #[cfg(feature = "alloc")]
            Self::Owned { entries, .. } => {
                entries.resize(total, [0; 64]);
                entries.as_mut_slice()
            }
        };
        merge(entries, original, distinct(ordered.rev()));
        Ok(())
    }

    pub(super) fn reserve(&mut self, additional: usize) -> Result<(), Error> {
        let needed = self
            .as_slice()
            .len()
            .checked_add(additional)
            .ok_or(Error::Overflow)?;
        if needed > self.limit() {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "alloc")]
        if let Self::Owned { entries, limit } = self
            && needed > entries.capacity()
        {
            let next = needed.max(entries.capacity().saturating_mul(2)).min(*limit);
            entries
                .try_reserve_exact(next - entries.len())
                .map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    /// Insert into existing capacity; committing a queued reply never allocates.
    pub(super) fn insert_reserved(&mut self, digest: Digest) -> Result<(), Error> {
        let Err(index) = self.as_slice().binary_search(&digest) else {
            return Ok(());
        };
        self.insert_at_reserved(index, digest)
    }

    fn insert_at_reserved(&mut self, index: usize, digest: Digest) -> Result<(), Error> {
        match self {
            Self::Borrowed { entries, len } if *len < entries.len() => {
                entries.copy_within(index..*len, index + 1);
                entries[index] = digest;
                *len += 1;
            }
            #[cfg(feature = "alloc")]
            Self::Owned { entries, limit } if entries.len() < entries.capacity().min(*limit) => {
                entries.insert(index, digest);
            }
            _ => return Err(Error::Capacity),
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        match self {
            Self::Borrowed { len, .. } => *len = 0,
            #[cfg(feature = "alloc")]
            Self::Owned { entries, .. } => *entries = Vec::new(),
        }
    }
}

fn distinct<'a>(ordered: impl Iterator<Item = &'a Digest>) -> impl Iterator<Item = &'a Digest> {
    let mut previous = None;
    ordered.filter(move |&digest| previous.replace(digest) != Some(digest))
}

fn locate(retained: &[Digest], digest: &Digest) -> Result<usize, usize> {
    // The previous lookup already skipped an old prefix. Check nearby ranks
    // first, then narrow a large gap without walking through it.
    let mut start = 0;
    let mut end = 1_usize;
    while let Some(candidate) = retained.get(end - 1) {
        match candidate.cmp(digest) {
            Ordering::Equal => return Ok(end - 1),
            Ordering::Greater => {
                end -= 1;
                break;
            }
            Ordering::Less => {
                start = end;
                end = end.saturating_mul(2);
            }
        }
    }
    retained[start..end.min(retained.len())]
        .binary_search(digest)
        .map(|index| start + index)
        .map_err(|index| start + index)
}

fn merge<'a>(
    entries: &mut [Digest],
    mut original: usize,
    incoming: impl Iterator<Item = &'a Digest>,
) {
    // Fill from the end while the unread old entries are still in place.
    let mut write = entries.len();
    'new: for digest in incoming {
        while original > 0 {
            match entries[original - 1].cmp(digest) {
                Ordering::Less => break,
                Ordering::Equal => continue 'new,
                Ordering::Greater => {
                    original -= 1;
                    write -= 1;
                    entries[write] = entries[original];
                }
            }
        }
        write -= 1;
        entries[write] = *digest;
        if write == original {
            // All additions are in place. The remaining prefix already matches.
            break;
        }
    }
}
