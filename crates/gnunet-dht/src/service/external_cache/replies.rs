//! Bound allocations received from an external cache before keeping them across turns.

use super::{CacheRow, Scope};
use crate::service::copy;
use alloc::vec::Vec;
use gnunet_types::Error;

impl Scope {
    pub(in crate::service) fn bound_replies(
        self,
        mut rows: Vec<CacheRow>,
    ) -> Result<Vec<CacheRow>, Error> {
        let limit = self.limits.cache_records;
        rows.truncate(limit);

        let mut payload_room = self.limits.cache_bytes;
        let mut path_room = self.path_budget;
        // Select by visible length first so allocator slack cannot displace a
        // later usable hit. Preserve the backend's order among retained rows.
        rows.retain(|row| {
            let payload = row.payload.len();
            let path = row.put_path.len();
            if payload > self.limits.block_bytes.min(payload_room)
                || path > self.path_limit.min(path_room)
            {
                return false;
            }
            payload_room -= payload;
            path_room -= path;
            true
        });

        rows.retain_mut(|row| {
            let Some(payload_spare) = fit_spare(&mut row.payload, payload_room) else {
                return false;
            };
            let Some(path_spare) = fit_spare(&mut row.put_path, path_room) else {
                return false;
            };
            payload_room -= payload_spare;
            path_room -= path_spare;
            true
        });

        if rows.is_empty() {
            return Ok(Vec::new());
        }
        if rows.capacity() <= limit {
            return Ok(rows);
        }
        let mut compact = Vec::new();
        compact
            .try_reserve_exact(rows.len())
            .map_err(|_| Error::Capacity)?;
        if compact.capacity() > limit {
            return Err(Error::Capacity);
        }
        compact.append(&mut rows);
        Ok(compact)
    }
}

fn fit_spare(bytes: &mut Vec<u8>, room: usize) -> Option<usize> {
    let spare = bytes.capacity() - bytes.len();
    if spare <= room {
        return Some(spare);
    }
    let compact = copy(bytes).ok()?;
    let spare = compact.capacity() - compact.len();
    if spare > room {
        return None;
    }
    *bytes = compact;
    Some(spare)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::Limits;

    const SCOPE: Scope = Scope {
        limits: Limits {
            cache_records: 5,
            cache_bytes: 10,
            block_bytes: 8,
            clients: 1,
            queries: 1,
            monitors: 0,
            seen_hashes: 1,
            output_frames: 1,
            output_bytes: 128,
            approximate_keys: 1,
        },
        identity: None,
        path_budget: 6,
        path_limit: 4,
    };

    fn row(payload: &[u8], path: &[u8]) -> CacheRow {
        CacheRow {
            key: [0; 64],
            kind: 1,
            options: 0,
            expiration: 0,
            hash: [0; 64],
            payload: payload.to_vec(),
            put_path: path.to_vec(),
            truncated_peer: None,
            routing_identity: None,
        }
    }

    #[test]
    fn cache_completion_bounds_hidden_capacity_without_displacing_hits() -> Result<(), Error> {
        let mut first = row(b"abcd", &[1; 2]);
        first.payload.reserve_exact(32);
        first.put_path.reserve_exact(32);
        let first_payload = first.payload.as_ptr();
        let first_path = first.put_path.as_ptr();
        let second = row(b"efgh", &[2; 4]);
        let second_payload = second.payload.as_ptr();
        let second_path = second.put_path.as_ptr();

        let mut rows = Vec::with_capacity(128);
        rows.extend([
            row(b"oversized", &[]),
            first,
            row(b"rejected", &[]),
            second,
            row(b"ij", &[]),
            row(b"", &[]),
        ]);
        let rows = SCOPE.bound_replies(rows)?;
        assert!(rows.capacity() <= SCOPE.limits.cache_records);
        let [first, second, last] = rows.as_slice() else {
            return Err(Error::Conflict);
        };
        assert_eq!(first.payload, b"abcd");
        assert_eq!(first.put_path, [1; 2]);
        assert_ne!(first.payload.as_ptr(), first_payload);
        assert_ne!(first.put_path.as_ptr(), first_path);
        assert_eq!(second.payload.as_ptr(), second_payload);
        assert_eq!(second.put_path.as_ptr(), second_path);
        assert_eq!(last.payload, b"ij");
        assert_eq!(rows.iter().map(|r| r.payload.capacity()).sum::<usize>(), 10);
        assert_eq!(rows.iter().map(|r| r.put_path.capacity()).sum::<usize>(), 6);
        Ok(())
    }

    #[test]
    fn bounded_cache_completion_keeps_the_original_table() -> Result<(), Error> {
        let rows = alloc::vec![row(b"abcd", &[])];
        let table = rows.as_ptr();
        let rows = SCOPE.bound_replies(rows)?;
        assert_eq!(rows.as_ptr(), table);
        Ok(())
    }
}
