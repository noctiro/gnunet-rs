use std::{collections::HashMap, hash::Hash};

/// Trim a native request index after its owner removes a mapping.
/// At a quarter full or less, leave room for twice the live mappings and at
/// least `floor` entries. A zero floor releases a drained index. Never grow
/// an undersized table or lose live mappings if the smaller allocation fails.
pub fn reclaim_sparse_index<K: Eq + Hash, V>(index: &mut HashMap<K, V>, floor: usize) {
    let capacity = index.capacity();
    if index.len() > capacity / 4 || floor > capacity / 2 {
        return;
    }
    let target = (index.len() * 2).max(floor);
    let mut compact = HashMap::with_hasher(index.hasher().clone());
    if compact.try_reserve(target).is_ok() {
        compact.extend(index.drain());
        *index = compact;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    #[test]
    fn trimming_preserves_noncopy_mappings_hash_seed_and_owner_floor() {
        let mut index = HashMap::new();
        reclaim_sparse_index(&mut index, 4);
        assert_eq!(index.capacity(), 0);
        index.extend((0..256).map(|id| (id, id.to_string())));
        let full = index.capacity();
        let fingerprint = index.hasher().hash_one(7);
        reclaim_sparse_index(&mut index, 0);
        assert_eq!(index.capacity(), full);
        index.retain(|id, _| *id < 8);
        reclaim_sparse_index(&mut index, 4);
        assert!(index.capacity() < full);
        assert_eq!(index.hasher().hash_one(7), fingerprint);
        for id in 0..8 {
            assert_eq!(index[&id], id.to_string());
        }
        index.clear();
        reclaim_sparse_index(&mut index, 4);
        assert!(index.capacity() >= 4);
        reclaim_sparse_index(&mut index, 0);
        assert_eq!(index.capacity(), 0);
    }
}
