//! Lookup-result expiry uses only shadows to extend records of the same type.
use gnunet_gns_client_host::{RecordData, RecordFlags, RecordType};
use gnunet_types::AbsoluteTime;
use std::collections::{HashMap, TryReserveError};

/// Per type, an ordinary set changes at its earliest expiry. If shadows exist,
/// the last shadow extends all earlier records and is itself part of the set.
enum TypeExpiry {
    Ordinary(u64),
    Shadow(u64),
}
impl TypeExpiry {
    fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::Ordinary(a), Self::Ordinary(b)) => *a = (*a).min(b),
            (Self::Shadow(a), Self::Shadow(b)) => *a = (*a).max(b),
            (slot @ Self::Ordinary(_), shadow @ Self::Shadow(_)) => *slot = shadow,
            (Self::Shadow(_), Self::Ordinary(_)) => {}
        }
    }
}

pub(super) struct Expirations {
    now: AbsoluteTime,
    by_type: HashMap<RecordType, TypeExpiry>,
}
impl Expirations {
    pub(super) fn new(now: AbsoluteTime) -> Self {
        Self {
            now,
            by_type: HashMap::new(),
        }
    }

    pub(super) fn observe(&mut self, record: RecordData<'_>) -> Result<(), TryReserveError> {
        let at = if record.has_relative_expiration() {
            self.now.as_micros().saturating_add(record.expiration_time)
        } else {
            record.expiration_time
        };
        let expiry = if record.flags.contains(RecordFlags::SHADOW) {
            TypeExpiry::Shadow(at)
        } else {
            TypeExpiry::Ordinary(at)
        };
        if let Some(current) = self.by_type.get_mut(&record.record_type) {
            current.merge(expiry);
        } else {
            self.by_type.try_reserve(1)?;
            self.by_type.insert(record.record_type, expiry);
        }
        Ok(())
    }

    pub(super) fn remaining(&self) -> Option<u64> {
        let at = self
            .by_type
            .values()
            .map(|value| match *value {
                TypeExpiry::Ordinary(at) | TypeExpiry::Shadow(at) => at,
            })
            .min()?;
        Some(if at == u64::MAX {
            u64::MAX
        } else {
            at.saturating_sub(self.now.as_micros())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_gns_client_host::{RecordFlags as F, RecordType as T};

    fn remaining(now: u64, records: &[(T, u64, F)]) -> Result<Option<u64>, TryReserveError> {
        let mut set = Expirations::new(AbsoluteTime::from_micros(now));
        for &(record_type, expiration_time, flags) in records {
            set.observe(RecordData {
                expiration_time,
                record_type,
                flags,
                data: &[],
            })?;
        }
        Ok(set.remaining())
    }

    #[test]
    fn only_same_type_shadows_extend_the_earliest_expiry() {
        let mut records = [
            (T::A, 101, F::NONE),
            (T::AAAA, 160, F::NONE),
            (T::A, 500, F::NONE),
            (T::A, 30, F::RELATIVE_EXPIRATION.union(F::SHADOW)),
            (T::A, 170, F::SHADOW),
        ];
        assert_eq!(remaining(100, &records[..3]), Ok(Some(1)));
        assert_eq!(remaining(100, &records[..4]), Ok(Some(30)));
        assert_eq!(remaining(100, &records), Ok(Some(60)));
        records.reverse();
        assert_eq!(remaining(100, &records), Ok(Some(60)));
    }

    #[test]
    fn empty_expired_and_unbounded_sets_remain_distinct() {
        assert_eq!(remaining(100, &[]), Ok(None));
        assert_eq!(remaining(100, &[(T::A, 99, F::NONE)]), Ok(Some(0)));
        assert_eq!(
            remaining(100, &[(T::A, u64::MAX, F::SHADOW)]),
            Ok(Some(u64::MAX))
        );
        assert_eq!(
            remaining(u64::MAX - 3, &[(T::A, 6, F::RELATIVE_EXPIRATION)]),
            Ok(Some(u64::MAX))
        );
    }
}
