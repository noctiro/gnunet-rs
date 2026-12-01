//! FIFO response cursors and shared inventory revision accounting.

use gnunet_identity::{Code, Snapshot};
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque};
use gnunet_types::Error;
use gnunet_wire::official::identity::Response;
use std::collections::VecDeque;

pub(super) enum Item {
    Initial {
        snapshot: Snapshot,
        index: usize,
    },
    Update {
        snapshot: Snapshot,
        index: usize,
        deleted: bool,
    },
    Code(Code),
}

impl Item {
    fn revision(&self) -> Option<u64> {
        match self {
            Self::Initial { snapshot, .. } | Self::Update { snapshot, .. } => {
                Some(snapshot.revision())
            }
            Self::Code(_) => None,
        }
    }

    pub(super) fn response(&self) -> Result<Response<'_>, Error> {
        let (snapshot, index, deleted) = match self {
            Self::Code(code) => return Ok(Response::ResultCode { code: code.value() }),
            Self::Initial { snapshot, index } if *index == snapshot.egos().len() => {
                return Ok(Response::EndOfList);
            }
            Self::Initial { snapshot, index } => (snapshot, *index, false),
            Self::Update {
                snapshot,
                index,
                deleted,
            } => (snapshot, *index, *deleted),
        };
        let ego = snapshot.egos().get(index).ok_or(Error::Stale)?;
        Ok(Response::Update {
            name: (!deleted).then(|| ego.name()),
            key: ego.key().view()?,
        })
    }

    fn advance(&mut self) -> bool {
        match self {
            Self::Initial { snapshot, index } if *index < snapshot.egos().len() => {
                *index += 1;
                false
            }
            _ => true,
        }
    }
}

pub(super) struct Output {
    items: VecDeque<Item>,
    limit: usize,
}

impl Output {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            items: VecDeque::new(),
            limit,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(super) fn push(&mut self, item: Item, versions: &mut Versions) -> Result<(), Error> {
        try_reserve_bounded_deque(&mut self.items, self.limit, 1)?;
        versions.retain(item.revision())?;
        self.items.push_back(item);
        Ok(())
    }

    pub(super) fn front(&self) -> Option<&Item> {
        self.items.front()
    }

    pub(super) fn advance(&mut self, versions: &mut Versions) {
        if self.items.front_mut().is_some_and(Item::advance)
            && let Some(item) = self.items.pop_front()
        {
            versions.release(item.revision());
            reclaim_sparse_deque(&mut self.items);
        }
    }

    pub(super) fn holds(&self, revision: u64) -> bool {
        self.items
            .iter()
            .any(|item| item.revision() == Some(revision))
    }

    pub(super) fn discard(self, versions: &mut Versions) {
        for item in self.items {
            versions.release(item.revision());
        }
    }
}

struct Revision {
    number: u64,
    cursors: usize,
}

pub(super) struct Versions {
    queued: Vec<Revision>,
    limit: usize,
    slots: usize,
}

impl Versions {
    pub(super) fn new(limit: usize, maximum_items: usize) -> Result<Self, Error> {
        // One commit can add one distinct revision before old sources retire.
        let slots = maximum_items.min(limit.checked_add(1).ok_or(Error::Overflow)?);
        let mut queued = Vec::new();
        queued
            .try_reserve_exact(slots)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            queued,
            limit,
            slots,
        })
    }

    fn find(&self, number: u64) -> Result<usize, usize> {
        self.queued
            .binary_search_by_key(&number, |entry| entry.number)
    }

    fn retain(&mut self, number: Option<u64>) -> Result<(), Error> {
        let Some(number) = number else {
            return Ok(());
        };
        match self.find(number) {
            Ok(index) => self.queued[index].cursors += 1,
            Err(index) if self.queued.len() < self.slots => {
                self.queued.insert(index, Revision { number, cursors: 1 });
            }
            Err(_) => return Err(Error::Capacity),
        }
        Ok(())
    }

    fn release(&mut self, number: Option<u64>) {
        let Some(number) = number else { return };
        let index = self.find(number);
        debug_assert!(index.is_ok(), "output cursor must retain its revision");
        if let Ok(index) = index {
            let entry = &mut self.queued[index];
            entry.cursors -= 1;
            if entry.cursors == 0 {
                self.queued.remove(index);
            }
        }
    }

    pub(super) fn oldest_excess(&self, current: u64) -> Option<u64> {
        // The live inventory counts once even if no peer has queued it.
        let count = self.queued.len() + usize::from(self.find(current).is_err());
        if count <= self.limit {
            return None;
        }
        self.queued.first().map(|entry| entry.number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_identity::{Core, Decision, KeyType, Mutation, SecretKeyView};

    fn commit(core: &mut Core, mutation: Mutation<'_>) -> Result<Snapshot, Error> {
        let Decision::Prepared(transaction) = core.begin(mutation)? else {
            return Err(Error::Conflict);
        };
        core.queued(&transaction)?;
        Ok(core.commit(&transaction)?.after)
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Compare retention across real cursor lifetimes"
    )]
    fn shared_revision_survives_until_the_last_cursor_finishes() -> Result<(), Error> {
        let mut core = Core::new(gnunet_identity::Limits::default(), Vec::new())?;
        let mut key = [0x42; 36];
        key[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
        let initial = commit(
            &mut core,
            Mutation::Create {
                name: b"old",
                key: SecretKeyView::new(&key)?,
            },
        )?;
        let renamed = commit(
            &mut core,
            Mutation::Rename {
                old: b"old",
                new: b"new",
            },
        )?;
        let previous = renamed.revision();
        let current = commit(&mut core, Mutation::Delete { name: b"new" })?.revision();

        let mut versions = Versions::new(2, 3)?;
        let mut first = Output::new(1);
        let mut second = Output::new(2);
        first.push(
            Item::Initial {
                snapshot: initial.clone(),
                index: 0,
            },
            &mut versions,
        )?;
        second.push(
            Item::Update {
                snapshot: initial.clone(),
                index: 0,
                deleted: false,
            },
            &mut versions,
        )?;
        let delete = || Item::Update {
            snapshot: renamed.clone(),
            index: 0,
            deleted: true,
        };
        assert_eq!(first.push(delete(), &mut versions), Err(Error::Capacity));
        assert_eq!(versions.oldest_excess(current), None);
        second.push(delete(), &mut versions)?;
        assert_eq!(versions.oldest_excess(previous), None);
        assert_eq!(versions.oldest_excess(current), Some(initial.revision()));

        first.advance(&mut versions);
        assert!(matches!(
            first.front().ok_or(Error::NotReady)?.response()?,
            Response::EndOfList
        ));
        second.advance(&mut versions);
        assert!(!second.holds(initial.revision()));
        assert_eq!(versions.oldest_excess(current), Some(initial.revision()));

        first.advance(&mut versions);
        assert!(first.is_empty());
        assert_eq!(versions.oldest_excess(current), None);
        second.discard(&mut versions);
        first.push(
            Item::Initial {
                snapshot: initial,
                index: 0,
            },
            &mut versions,
        )?;
        assert_eq!(versions.oldest_excess(current), None);
        Ok(())
    }
}
