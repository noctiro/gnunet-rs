//! Map checked CHK positions to their original ordered PUT rows.
use super::{Error, Put};
use gnunet_fs::{
    Content,
    content::{Layout, MAX_TREE_LEVELS, Node},
};
use std::num::NonZeroUsize;

/// One dense row per node of a bounded layout. The layout, rather than an
/// incoming ordinal, controls allocation and keeps distinct levels disjoint.
pub(super) struct Positions {
    layout: Layout,
    first: [usize; MAX_TREE_LEVELS as usize],
    rows: Vec<Option<NonZeroUsize>>,
}

impl Positions {
    pub(super) fn check(
        puts: &[Put],
        content: Content,
        mut payload_matches: impl FnMut(&Put, Node) -> bool,
    ) -> Result<Self, Error> {
        let layout = Layout::new(content.size);
        let mut first = [0; MAX_TREE_LEVELS as usize];
        let mut count = 0usize;
        for level in 0..layout.levels() {
            first[usize::from(level)] = count;
            let nodes = usize::try_from(layout.node_count(level)?).map_err(|_| Error::Limit)?;
            count = count.checked_add(nodes).ok_or(Error::Limit)?;
        }
        if puts.len() != count {
            return Err(Error::Binding);
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).map_err(|_| Error::Limit)?;
        rows.resize(count, None);
        let mut positions = Self {
            layout,
            first,
            rows,
        };
        for (index, put) in puts.iter().enumerate() {
            let position = put.position.ok_or(Error::Binding)?;
            let node = layout.node(position.level, position.index)?;
            let slot = positions.slot(node).ok_or(Error::Binding)?;
            let row = positions.rows.get_mut(slot).ok_or(Error::Binding)?;
            if !payload_matches(put, node) || row.is_some() {
                return Err(Error::Binding);
            }
            *row = NonZeroUsize::new(index + 1);

            // Each child must already be present. Sibling order is independent
            // of the dense layout used to look up positions.
            for child in 0..node.child_count() {
                if positions.get(node.child(child)?).is_none() {
                    return Err(Error::Binding);
                }
            }
        }
        let last = puts.last().ok_or(Error::Binding)?;
        if positions.get(layout.root()) != Some(puts.len() - 1) || last.key != content.query {
            return Err(Error::Binding);
        }
        Ok(positions)
    }

    fn slot(&self, node: Node) -> Option<usize> {
        if node.layout() != self.layout {
            return None;
        }
        let first = self.first[usize::from(node.level())];
        first.checked_add(usize::try_from(node.ordinal()).ok()?)
    }

    pub(super) fn get(&self, node: Node) -> Option<usize> {
        self.rows
            .get(self.slot(node)?)?
            .map(|index| index.get() - 1)
    }
}
