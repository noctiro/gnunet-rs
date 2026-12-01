//! Immutable membership shared by working snapshots and committed pages.

use super::{EpochMemberCell, Snapshot};
use crate::ContactKey;
use core::num::NonZeroU64;

pub(crate) const CONTACT_BYTES: usize = 2 * size_of::<u64>();

#[derive(Clone, Copy)]
pub(crate) enum MemberSet<'a> {
    Cells(&'a [EpochMemberCell]),
    Encoded(&'a [[u8; CONTACT_BYTES]]),
}

impl MemberSet<'_> {
    pub(crate) const EMPTY: Self = Self::Cells(&[]);
}

impl<'a> MemberSet<'a> {
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Cells(cells) => cells.len(),
            Self::Encoded(cells) => cells.len(),
        }
    }

    pub(crate) fn cells(
        self,
    ) -> impl ExactSizeIterator<Item = EpochMemberCell> + DoubleEndedIterator + 'a {
        (0..self.len()).map(move |index| match self {
            Self::Cells(cells) => cells[index],
            Self::Encoded(cells) => {
                let (words, _) = cells[index].as_chunks::<8>();
                // The archive decoder checked the index and generation before
                // lending this snapshot, including on 32-bit targets.
                EpochMemberCell(ContactKey {
                    index: u64::from_be_bytes(words[0]) as usize,
                    generation: NonZeroU64::new(u64::from_be_bytes(words[1]))
                        .unwrap_or(NonZeroU64::MIN),
                })
            }
        })
    }

    pub(crate) fn contacts(
        self,
    ) -> impl ExactSizeIterator<Item = ContactKey> + DoubleEndedIterator + 'a {
        self.cells().map(EpochMemberCell::contact)
    }

    pub(crate) fn contains(self, contact: EpochMemberCell) -> bool {
        match self {
            Self::Cells(cells) => cells.contains(&contact),
            Self::Encoded(_) => self.cells().any(|cell| cell == contact),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EpochParent<'a> {
    Root,
    Working(&'a Snapshot),
    Committed(MemberSet<'a>),
}

impl<'a> EpochParent<'a> {
    pub(super) fn members(self, fixed: &'a [EpochMemberCell]) -> MemberSet<'a> {
        match self {
            Self::Root => MemberSet::EMPTY,
            Self::Working(snapshot) => MemberSet::Cells(snapshot.cells(fixed)),
            Self::Committed(members) => members,
        }
    }
}
