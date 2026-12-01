//! Packed masks for consecutive or explicitly numbered groups of element rows.

use core::ops::Range;

pub(super) const ROWS_PER_GROUP: usize = u8::BITS as usize;
const MASK_BYTES: usize = 3;
const ADDRESS_BYTES: usize = core::mem::size_of::<u32>();
const SPARSE_BYTES: usize = ADDRESS_BYTES + MASK_BYTES;
pub(super) type Masks = [u8; MASK_BYTES];
type SparseWord = [u8; SPARSE_BYTES];

#[derive(Clone, Copy)]
pub(super) enum Encoding {
    Dense { first_group: u32 },
    Sparse,
}

impl Encoding {
    pub(super) const EMPTY: Self = Self::Dense { first_group: 0 };

    pub(super) const fn dense_bytes(rows: usize) -> usize {
        rows.div_ceil(ROWS_PER_GROUP) * MASK_BYTES
    }

    pub(super) fn for_selection(rows: Range<usize>, used_groups: usize) -> (Self, usize) {
        let first = rows.start / ROWS_PER_GROUP;
        let dense_bytes = Self::dense_bytes(rows.end - first * ROWS_PER_GROUP);
        if let Some(sparse_bytes) = used_groups.checked_mul(SPARSE_BYTES)
            && sparse_bytes < dense_bytes
        {
            return (Self::Sparse, sparse_bytes);
        }
        (
            Self::Dense {
                first_group: first as u32,
            },
            dense_bytes,
        )
    }

    pub(super) const fn group_count(self, bytes: &[u8]) -> usize {
        bytes.len()
            / match self {
                Self::Dense { .. } => MASK_BYTES,
                Self::Sparse => SPARSE_BYTES,
            }
    }

    pub(super) fn select(self, bytes: &mut [u8], rows: impl Iterator<Item = usize>, report: bool) {
        match self {
            Self::Dense { first_group } => {
                let masks = bytes.as_chunks_mut::<MASK_BYTES>().0;
                for row in rows {
                    let group = row / ROWS_PER_GROUP - first_group as usize;
                    select_bit(&mut masks[group], row, report);
                }
            }
            Self::Sparse => {
                let words = bytes.as_chunks_mut::<SPARSE_BYTES>().0;
                let mut previous = None;
                let mut index = 0;
                for row in rows {
                    let group = (row / ROWS_PER_GROUP) as u32;
                    if previous != Some(group) {
                        index += usize::from(previous.is_some());
                        words[index][..ADDRESS_BYTES].copy_from_slice(&group.to_le_bytes());
                        previous = Some(group);
                    }
                    select_bit(sparse_masks_mut(&mut words[index]), row, report);
                }
                debug_assert_eq!(index + 1, words.len());
            }
        }
    }

    pub(super) fn masks(self, bytes: &[u8], index: usize) -> &Masks {
        match self {
            Self::Dense { .. } => &bytes.as_chunks::<MASK_BYTES>().0[index],
            Self::Sparse => sparse_masks(&bytes.as_chunks::<SPARSE_BYTES>().0[index]),
        }
    }

    pub(super) fn masks_mut(self, bytes: &mut [u8], index: usize) -> &mut Masks {
        match self {
            Self::Dense { .. } => &mut bytes.as_chunks_mut::<MASK_BYTES>().0[index],
            Self::Sparse => sparse_masks_mut(&mut bytes.as_chunks_mut::<SPARSE_BYTES>().0[index]),
        }
    }

    pub(super) fn first_row(self, bytes: &[u8], index: usize) -> usize {
        match self {
            Self::Dense { first_group } => (first_group as usize + index) * ROWS_PER_GROUP,
            Self::Sparse => sparse_start(&bytes.as_chunks::<SPARSE_BYTES>().0[index]),
        }
    }

    pub(super) fn groups(self, bytes: &[u8]) -> impl Iterator<Item = (usize, &Masks)> {
        let (first, dense, sparse) = match self {
            Self::Dense { first_group } => (
                first_group as usize,
                bytes.as_chunks::<MASK_BYTES>().0,
                &[][..],
            ),
            Self::Sparse => (0, &[][..], bytes.as_chunks::<SPARSE_BYTES>().0),
        };
        dense
            .iter()
            .enumerate()
            .map(move |(offset, masks)| ((first + offset) * ROWS_PER_GROUP, masks))
            .chain(
                sparse
                    .iter()
                    .map(|word| (sparse_start(word), sparse_masks(word))),
            )
    }

    pub(super) fn next_report_group(self, bytes: &[u8], groups: Range<usize>) -> Option<usize> {
        let first = groups.start;
        let offset = match self {
            Self::Dense { .. } => bytes.as_chunks::<MASK_BYTES>().0[groups]
                .iter()
                .position(|[_, _, reports]| *reports != 0),
            Self::Sparse => bytes.as_chunks::<SPARSE_BYTES>().0[groups]
                .iter()
                .position(|word| sparse_masks(word)[2] != 0),
        }?;
        Some(first + offset)
    }

    pub(super) fn visit_groups_mut(
        self,
        bytes: &mut [u8],
        mut visit: impl FnMut(usize, usize, &mut Masks),
    ) {
        match self {
            Self::Dense { first_group } => {
                for (index, masks) in bytes.as_chunks_mut::<MASK_BYTES>().0.iter_mut().enumerate() {
                    visit(
                        index,
                        (first_group as usize + index) * ROWS_PER_GROUP,
                        masks,
                    );
                }
            }
            Self::Sparse => {
                for (index, word) in bytes
                    .as_chunks_mut::<SPARSE_BYTES>()
                    .0
                    .iter_mut()
                    .enumerate()
                {
                    visit(index, sparse_start(word), sparse_masks_mut(word));
                }
            }
        }
    }
}

fn select_bit([members, active, reports]: &mut Masks, row: usize, report: bool) {
    let bit = 1 << (row % ROWS_PER_GROUP);
    *members |= bit;
    *active |= bit;
    if report {
        *reports |= bit;
    }
}

fn sparse_start(word: &SparseWord) -> usize {
    let [a, b, c, d, ..] = *word;
    u32::from_le_bytes([a, b, c, d]) as usize * ROWS_PER_GROUP
}

fn sparse_masks(word: &SparseWord) -> &Masks {
    let [_, _, _, _, masks @ ..] = word;
    masks
}

fn sparse_masks_mut(word: &mut SparseWord) -> &mut Masks {
    let [_, _, _, _, masks @ ..] = word;
    masks
}
