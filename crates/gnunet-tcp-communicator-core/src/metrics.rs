//! Read-only official communicator-tcp observations, without IPC or a publisher.
//! Plain owned counters preserve the original Session/owner Send and Sync traits.
use crate::wire;
/// Exact ordinary nonpersistent names from the pinned TCP communicator.
pub const METRIC_NAMES: [&[u8]; 6] = [
    b"# queues active",
    b"# messages lost in communicator API towards CORE",
    b"# bytes lost due to CORE not running",
    b"# bytes decrypted with BOX",
    b"# messages decrypted with BOX",
    b"# rekeying successful",
];
/// Actual source coordinates, not a STATISTICS write, crypto capability or ACK.
/// Index zero is a current local queue gauge; the other five are lifetime totals.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Metrics {
    values: [u64; 6],
    overflowed: bool,
}
impl Metrics {
    /// Fixed source coordinates in METRIC_NAMES order.
    #[must_use]
    pub const fn values(&self) -> &[u64; 6] {
        &self.values
    }
    /// Permanent observation overflow. Business processing is unaffected.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }
    /// Pair actual coordinates with exact public names, with no allocation.
    pub fn entries(self) -> impl ExactSizeIterator<Item = (&'static [u8], u64)> {
        METRIC_NAMES.into_iter().zip(self.values)
    }
    fn add(&mut self, index: usize, value: u64) {
        match self.values[index].checked_add(value) {
            Some(total) => self.values[index] = total,
            None => {
                self.values[index] = u64::MAX;
                self.overflowed = true;
            }
        }
    }
    fn bytes(&mut self, index: usize, bytes: usize) {
        match u64::try_from(bytes) {
            Ok(bytes) => self.add(index, bytes),
            Err(_) => self.overflowed = true,
        }
    }
    pub(crate) fn queue(&mut self, live: bool) {
        self.values[0] = u64::from(live);
    }
    pub(crate) fn box_decrypted(&mut self, payload: usize) {
        match payload.checked_add(wire::BOX_PREFIX) {
            Some(bytes) => self.bytes(3, bytes),
            None => self.overflowed = true,
        }
        self.add(4, 1);
    }
    pub(crate) fn receive_failed(&mut self) {
        self.add(1, 1);
    }
    pub(crate) fn core_unavailable(&mut self, payload: usize) {
        self.bytes(2, payload);
    }
    pub(crate) fn rekey_applied(&mut self) {
        self.add(5, 1);
    }
    /// Include one owner's current queue gauge and lifetime counters once.
    pub fn add_active(&mut self, source: Self) {
        for (index, value) in source.values.into_iter().enumerate() {
            self.add(index, value);
        }
        self.overflowed |= source.overflowed;
    }
    /// Include only a retired owner's lifetime counters in a separate aggregate.
    pub fn add_retired(&mut self, source: Self) {
        for (index, value) in source.values.into_iter().enumerate().skip(1) {
            self.add(index, value);
        }
        self.overflowed |= source.overflowed;
    }

    /// Account for changes on an already included session.
    /// The inputs bracket one update of the same session. Its lifetime counters
    /// are monotonic, and only the live queue gauge can decrease.
    pub fn update_active(&mut self, before: &Self, after: &Self) {
        let previous_queues = before.values[0];
        let current_queues = after.values[0];
        if current_queues < previous_queues {
            self.values[0] = self.values[0].saturating_sub(previous_queues - current_queues);
        } else {
            self.add(0, current_queues - previous_queues);
        }
        for index in 1..self.values.len() {
            self.add(
                index,
                after.values[index].saturating_sub(before.values[index]),
            );
        }
        self.overflowed |= after.overflowed;
    }
}

#[cfg(test)]
mod tests {
    use super::Metrics;

    #[test]
    fn active_changes_keep_lifetime_overflow_after_queue_close() {
        let mut totals = Metrics::default();
        let mut other = Metrics::default();
        other.queue(true);
        other.add(1, u64::MAX);
        totals.add_active(other);

        let mut live = Metrics::default();
        live.queue(true);
        totals.add_active(live);
        assert!(!totals.overflowed());
        let mut updated = live;
        updated.receive_failed();
        totals.update_active(&live, &updated);
        assert!(totals.overflowed());

        let mut closed = updated;
        closed.queue(false);
        totals.update_active(&updated, &closed);
        assert_eq!(totals.values(), &[1, u64::MAX, 0, 0, 0, 0]);
        assert!(totals.overflowed());

        let mut source_overflow = other;
        source_overflow.receive_failed();
        let mut totals = other;
        totals.update_active(&other, &source_overflow);
        assert_eq!(totals.values(), other.values());
        assert!(totals.overflowed());
    }
}
