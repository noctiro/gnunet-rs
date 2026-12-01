//! A set's live rows in physical order. Links are stored in the elements.

use super::{ElementSlot, Row};
use core::ops::Range;

type Link = Option<Row>;
pub(super) type Branches = [Link; 2];

#[derive(Clone, Copy, Default)]
pub(super) struct Rows {
    root: Link,
    len: u32,
}

impl Rows {
    pub(super) const EMPTY: Self = Self { root: None, len: 0 };

    pub(super) fn insert(&mut self, slots: &mut [ElementSlot<'_>], row: usize) {
        let row = Row::at(row);
        let stored = &mut slots[row.index()].stored;
        debug_assert_eq!(stored.height, 0);
        stored.height = 1;
        self.root = Some(insert(slots, self.root, row));
        self.len += 1;
    }

    pub(super) fn remove(&mut self, slots: &mut [ElementSlot<'_>], row: usize) {
        let row = Row::at(row);
        debug_assert_ne!(slots[row.index()].stored.height, 0);
        if let Some(root) = self.root {
            self.root = remove(slots, root, row);
        }
        self.len -= 1;
        unlink(slots, row.index());
    }

    pub(super) fn cursor(self, slots: &[ElementSlot<'_>]) -> Cursor {
        let Some(root) = self.root else {
            return Cursor::Contiguous(0..0);
        };
        let first = edge(slots, root, 0).index();
        let end = edge(slots, root, 1).index() + 1;
        if end - first == self.len as usize {
            Cursor::Contiguous(first..end)
        } else {
            Cursor::Tree(InOrder {
                next: Some(root),
                path: [Row::FIRST; MAX_HEIGHT],
                depth: 0,
            })
        }
    }
}

pub(super) fn unlink(slots: &mut [ElementSlot<'_>], row: usize) {
    let stored = &mut slots[row].stored;
    stored.branches = [None; 2];
    stored.height = 0;
}

// Minimum nodes by height: one root plus subtrees of heights h - 1 and h - 2.
const MAX_HEIGHT: usize = {
    let (mut shorter, mut count) = (0_u64, 1_u64);
    let mut height = 0;
    while count <= u32::MAX as u64 {
        let next = 1 + count + shorter;
        shorter = count;
        count = next;
        height += 1;
    }
    height
};

pub(super) enum Cursor {
    Contiguous(Range<usize>),
    Tree(InOrder),
}

impl Cursor {
    pub(super) fn next(&mut self, slots: &[ElementSlot<'_>]) -> Option<usize> {
        match self {
            Self::Contiguous(rows) => rows.next(),
            Self::Tree(rows) => rows.next(slots).map(Row::index),
        }
    }
}

#[derive(Clone)]
pub(super) struct InOrder {
    next: Link,
    path: [Row; MAX_HEIGHT],
    depth: usize,
}

impl InOrder {
    pub(super) fn next(&mut self, slots: &[ElementSlot<'_>]) -> Link {
        while let Some(row) = self.next {
            self.path[self.depth] = row;
            self.depth += 1;
            self.next = branches(slots, row)[0];
        }
        self.depth = self.depth.checked_sub(1)?;
        let row = self.path[self.depth];
        self.next = branches(slots, row)[1];
        Some(row)
    }
}

fn insert(slots: &mut [ElementSlot<'_>], root: Link, row: Row) -> Row {
    let Some(root) = root else { return row };
    debug_assert_ne!(root, row);
    let side = usize::from(row > root);
    let child = branches(slots, root)[side];
    slots[root.index()].stored.branches[side] = Some(insert(slots, child, row));
    rebalance(slots, root)
}

fn remove(slots: &mut [ElementSlot<'_>], root: Row, row: Row) -> Link {
    let children = branches(slots, root);
    if root != row {
        let side = usize::from(row > root);
        if let Some(child) = children[side] {
            slots[root.index()].stored.branches[side] = remove(slots, child, row);
        }
        return Some(rebalance(slots, root));
    }
    match children {
        [None, other] | [other, None] => other,
        [left, Some(right)] => {
            let (next, remaining) = take_first(slots, right);
            slots[next.index()].stored.branches = [left, remaining];
            Some(rebalance(slots, next))
        }
    }
}

fn take_first(slots: &mut [ElementSlot<'_>], root: Row) -> (Row, Link) {
    let [left, right] = branches(slots, root);
    if let Some(left) = left {
        let (first, remaining) = take_first(slots, left);
        slots[root.index()].stored.branches[0] = remaining;
        (first, Some(rebalance(slots, root)))
    } else {
        (root, right)
    }
}

fn edge(slots: &[ElementSlot<'_>], mut root: Row, side: usize) -> Row {
    while let Some(next) = branches(slots, root)[side] {
        root = next;
    }
    root
}

fn branches(slots: &[ElementSlot<'_>], row: Row) -> Branches {
    slots[row.index()].stored.branches
}

fn height(slots: &[ElementSlot<'_>], link: Link) -> u8 {
    link.map_or(0, |row| slots[row.index()].stored.height)
}

fn heights(slots: &[ElementSlot<'_>], root: Row) -> [u8; 2] {
    branches(slots, root).map(|link| height(slots, link))
}

fn refresh(slots: &mut [ElementSlot<'_>], root: Row) {
    let [left, right] = heights(slots, root);
    slots[root.index()].stored.height = left.max(right) + 1;
}

fn rebalance(slots: &mut [ElementSlot<'_>], root: Row) -> Row {
    let [left, right] = heights(slots, root);
    if left.abs_diff(right) <= 1 {
        slots[root.index()].stored.height = left.max(right) + 1;
        return root;
    }
    let side = usize::from(right > left);
    let opposite = 1 - side;
    let Some(mut child) = branches(slots, root)[side] else {
        return root;
    };
    let subtree = heights(slots, child);
    if subtree[opposite] > subtree[side]
        && let Some(inner) = branches(slots, child)[opposite]
    {
        child = rotate(slots, child, inner, opposite);
        slots[root.index()].stored.branches[side] = Some(child);
    }
    rotate(slots, root, child, side)
}

fn rotate(slots: &mut [ElementSlot<'_>], root: Row, child: Row, side: usize) -> Row {
    let opposite = 1 - side;
    slots[root.index()].stored.branches[side] = branches(slots, child)[opposite];
    slots[child.index()].stored.branches[opposite] = Some(root);
    refresh(slots, root);
    refresh(slots, child);
    child
}
