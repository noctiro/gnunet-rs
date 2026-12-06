//! Project signed expiry onto the native elapsed clock of one live lookup.
use crate::time::Sample;
use gnunet_types::{AbsoluteTime, Error, MonoInstant};

/// Keep the highest observed UTC offset for the original GET. A different
/// result, even on a replacement MQ, cannot renew an earlier absolute expiry.
pub(super) struct Freshness {
    elapsed: MonoInstant,
    projected: AbsoluteTime,
}

impl Freshness {
    pub(super) const fn new(sample: Sample) -> Self {
        Self {
            elapsed: sample.monotonic,
            projected: sample.absolute,
        }
    }

    pub(super) fn observe(&mut self, sample: Sample) -> Result<(), Error> {
        let elapsed = sample.monotonic.duration_since(self.elapsed)?;
        self.projected = self
            .projected
            .after(elapsed)
            .unwrap_or(AbsoluteTime::NEVER)
            .max(sample.absolute);
        self.elapsed = sample.monotonic;
        Ok(())
    }

    pub(super) const fn absolute(&self) -> AbsoluteTime {
        self.projected
    }

    pub(super) fn is_live(&self, expiration: AbsoluteTime) -> bool {
        expiration.is_never() || expiration > self.projected
    }

    pub(super) fn deadline(
        &self,
        expiration: AbsoluteTime,
        limit: MonoInstant,
    ) -> Option<MonoInstant> {
        if limit <= self.elapsed || !self.is_live(expiration) {
            return None;
        }
        if expiration.is_never() {
            return Some(limit);
        }
        let remaining = expiration.duration_since(self.projected).ok()?;
        // Overflow is possible only beyond the already representable limit.
        Some(self.elapsed.after(remaining).unwrap_or(limit).min(limit))
    }
}
