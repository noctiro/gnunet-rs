//! Shared byte and row admission for SQL cache results.

use super::CacheLimits;
#[cfg(feature = "postgres")]
use super::sql_policy::Usage;
use gnunet_dht::service::CacheRow;
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;
use gnunet_wire::official::dht::{RESULT_FIXED_LEN, TRUNCATED_PEER_LEN};

pub(super) struct Replies {
    rows: Vec<CacheRow>,
    budget: ReplyBudget,
}

pub(super) struct ReplyBody {
    pub(super) payload: Vec<u8>,
    pub(super) put_path: Vec<u8>,
    pub(super) truncated_peer: Option<[u8; TRUNCATED_PEER_LEN]>,
}

#[derive(Clone, Copy)]
pub(super) struct ReplyBudget {
    remaining: usize,
    rows_left: usize,
    limits: CacheLimits,
}

impl ReplyBudget {
    pub(super) fn new(limits: CacheLimits) -> Self {
        Self {
            remaining: limits.reply_bytes,
            rows_left: limits.records,
            limits,
        }
    }

    pub(super) fn data_limit(&self) -> Option<usize> {
        if self.rows_left == 0 {
            return None;
        }
        self.remaining.checked_sub(RESULT_FIXED_LEN)
    }

    #[cfg(feature = "postgres")]
    pub(super) fn fits_all(&self, usage: Usage) -> bool {
        usage.records <= self.rows_left
            && usage
                .records
                .checked_mul(RESULT_FIXED_LEN + TRUNCATED_PEER_LEN)
                .and_then(|overhead| overhead.checked_add(usage.payload))
                .and_then(|bytes| bytes.checked_add(usage.path))
                .is_some_and(|bytes| bytes <= self.remaining)
    }

    pub(super) fn admit(
        &mut self,
        payload: usize,
        path: usize,
        truncated: bool,
    ) -> Result<bool, Error> {
        if !self.limits.valid_lengths(payload, path) {
            return Err(Error::InvalidInput);
        }
        // The payload and path have already been bounded by the wire maximum.
        let data = payload + path + usize::from(truncated) * TRUNCATED_PEER_LEN;
        if self.data_limit().is_none_or(|available| data > available) {
            return Ok(false);
        }
        self.remaining -= RESULT_FIXED_LEN + data;
        self.rows_left -= 1;
        Ok(true)
    }
}

impl Replies {
    pub(super) fn new(limits: CacheLimits) -> Self {
        Self {
            rows: Vec::new(),
            budget: ReplyBudget::new(limits),
        }
    }

    #[cfg(feature = "sqlite")]
    pub(super) fn data_limit(&self) -> Option<usize> {
        self.budget.data_limit()
    }

    #[cfg(feature = "sqlite")]
    pub(super) fn row_limit(&self) -> usize {
        self.budget.rows_left
    }

    pub(super) fn into_rows(self) -> Vec<CacheRow> {
        self.rows
    }

    /// Validate and account borrowed data before allocating its owned copies.
    /// The backend only decodes the remaining columns for an admitted row.
    pub(super) fn try_push<E>(
        &mut self,
        payload: &[u8],
        path: &[u8],
        truncated: Option<[u8; TRUNCATED_PEER_LEN]>,
        map: impl Fn(Error) -> E,
        build: impl FnOnce(ReplyBody) -> Result<CacheRow, E>,
    ) -> Result<bool, E> {
        let mut budget = self.budget;
        if !budget
            .admit(payload.len(), path.len(), truncated.is_some())
            .map_err(&map)?
        {
            return Ok(false);
        }
        try_reserve_bounded(&mut self.rows, budget.limits.records, 1).map_err(&map)?;
        let row = build(ReplyBody {
            payload: copy_bytes(payload).map_err(&map)?,
            put_path: copy_bytes(path).map_err(map)?,
            truncated_peer: truncated,
        })?;
        self.rows.push(row);
        self.budget = budget;
        Ok(true)
    }
}

fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::Capacity)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_row_preserves_budget_for_later_hit() -> Result<(), Error> {
        let mut budget = ReplyBudget::new(CacheLimits {
            records: 3,
            payload_bytes: 10,
            path_bytes: 0,
            block_bytes: 5,
            approximate_keys: 1,
            reply_bytes: 2 * RESULT_FIXED_LEN + 6,
        });
        assert!(budget.admit(5, 0, false)?);
        assert!(!budget.admit(4, 0, false)?);
        assert!(!budget.admit(1, 0, true)?);
        assert!(budget.admit(1, 0, false)?);
        assert!(budget.data_limit().is_none());
        Ok(())
    }
}
