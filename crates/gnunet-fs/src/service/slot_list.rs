use core::{mem, num::NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Slot(NonZeroU32);

impl Slot {
    pub(super) fn from_index(index: usize) -> Option<Self> {
        let one_based = u32::try_from(index).ok()?.checked_add(1)?;
        NonZeroU32::new(one_based).map(Self)
    }

    pub(super) const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Links {
    previous: Option<Slot>,
    pub(super) next: Option<Slot>,
}

impl Links {
    pub(super) const EMPTY: Self = Self::free(None);

    pub(super) const fn free(next: Option<Slot>) -> Self {
        Self {
            previous: None,
            next,
        }
    }
}

// Links live in caller slots so a queue can unlink an arbitrary canceled
// query without allocating or leaving a stale entry for a reused slot.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct List {
    head: Option<Slot>,
    tail: Option<Slot>,
}

impl List {
    pub(super) const fn front(self) -> Option<Slot> {
        self.head
    }

    pub(super) fn push_front<T>(
        &mut self,
        slots: &mut [T],
        item: Slot,
        links: impl Fn(&mut T) -> &mut Links,
    ) {
        *links(&mut slots[item.index()]) = Links {
            previous: None,
            next: self.head,
        };
        if let Some(head) = self.head {
            links(&mut slots[head.index()]).previous = Some(item);
        } else {
            self.tail = Some(item);
        }
        self.head = Some(item);
    }

    pub(super) fn push_back<T>(
        &mut self,
        slots: &mut [T],
        item: Slot,
        links: impl Fn(&mut T) -> &mut Links,
    ) {
        *links(&mut slots[item.index()]) = Links {
            previous: self.tail,
            next: None,
        };
        if let Some(tail) = self.tail {
            links(&mut slots[tail.index()]).next = Some(item);
        } else {
            self.head = Some(item);
        }
        self.tail = Some(item);
    }

    pub(super) fn remove<T>(
        &mut self,
        slots: &mut [T],
        item: Slot,
        links: impl Fn(&mut T) -> &mut Links,
    ) {
        let Links { previous, next } = mem::take(links(&mut slots[item.index()]));
        if let Some(previous) = previous {
            links(&mut slots[previous.index()]).next = next;
        } else {
            self.head = next;
        }
        if let Some(next) = next {
            links(&mut slots[next.index()]).previous = previous;
        } else {
            self.tail = previous;
        }
    }
}
