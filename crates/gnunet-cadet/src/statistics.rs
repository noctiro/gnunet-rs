//! Bounded observations of real CADET events, without network-success authority.
//! Stores belong to original owners or already-single-thread caller domains;
//! recycling channel/tunnel rows
//! does not lose cumulative observations. No global state, allocation or clock.
use core::cell::Cell;

// Keep each official statistic's index, name and gauge semantics together.
macro_rules! metrics {
    ($($key:ident => ($name:literal, $gauge:literal)),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub(crate) enum Metric { $($key),+ }
        /// Number of entries in a CADET statistics snapshot.
        pub const COUNT: usize = [$(Metric::$key),+].len();
        /// Official metric names in snapshot order.
        pub const NAMES: [&[u8]; COUNT] = [$($name),+];
        /// Whether each entry measures a current resource rather than cumulative events.
        pub const GAUGES: [bool; COUNT] = [$($gauge),+];
    };
}

metrics! {
    Clients => (b"# clients", true),
    Payload => (b"# payload received from clients", false),
    Channels => (b"# channels", false),
    DuplicateCreateAck => (b"# duplicate CREATE_ACKs", false),
    DuplicateDataWindow => (b"# duplicate DATA (ancient or future)", false),
    DuplicateData => (b"# duplicate DATA", false),
    SlowClient => (b"# messages dropped due to slow client", false),
    DuplicateDataAck => (b"# duplicate DATA_ACKs", false),
    KeepaliveSent => (b"# keepalives sent", false),
    Latencies => (b"# latencies observed", false),
    BufferUse => (b"# buffer use", true),
    FullBuffer => (b"# messages dropped due to full buffer", false),
    RouteDestroyed => (b"# messages dropped due to route destruction", false),
    Routes => (b"# routes", true),
    KxSent => (b"# KX transmitted", false),
    AuthSent => (b"# KX_AUTH transmitted", false),
    RatchetKnown => (b"# Ratchet key already known", false),
    RootKnown => (b"# Root key already known", false),
    UselessKx => (b"# Useless KX", false),
    KxReceived => (b"# KX received", false),
    DuplicateKx => (b"# Duplicate KX received", false),
    DuplicateUnverifiedKx => (b"# Duplicate unverified KX received", false),
    FreshKx => (b"# Fresh KX setup", false),
    RedundantAuth => (b"# redundant KX_AUTH received", false),
    AuthFailure => (b"# KX_AUTH not using our last KX received (auth failure)", false),
    AuthReceived => (b"# KX_AUTH received", false),
    KeepaliveReceived => (b"# keepalives received", false),
    EncryptedWithoutAnyKx => (b"# received encrypted without any KX", false),
    EncryptedWithoutKx => (b"# received encrypted without KX", false),
    UnableDecrypt => (b"# unable to decrypt", false),
    DecryptedBytes => (b"# decrypted bytes", false),
    EncryptedBytes => (b"# encrypted bytes", false),
}

#[cfg(feature = "peer-engine")]
#[derive(Clone, Copy)]
pub(crate) struct Gauge(Metric);

#[cfg(feature = "peer-engine")]
impl Gauge {
    pub(crate) const RELAY_FRAMES: Self = Self(Metric::BufferUse);
    pub(crate) const RELAY_ROUTES: Self = Self(Metric::Routes);
}

#[cfg(feature = "peer-engine")]
#[derive(Clone, Copy)]
pub(crate) enum GaugeChange {
    Added,
    Removed,
}

/// Diagnostic-only aggregate. Checked overflow fences publication; it does
/// not change protocol or manufacture a successful operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    values: [u64; COUNT],
    overflowed: bool,
}
impl Snapshot {
    /// Empty initial observation, not an assertion that any peer exists.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: [0; COUNT],
            overflowed: false,
        }
    }
    /// Values in NAMES order. Gauges are current; other entries are cumulative.
    #[must_use]
    pub const fn values(&self) -> &[u64; COUNT] {
        &self.values
    }
    /// At least one actual count could not fit. Never silently wrap/reset it.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }
    /// Supply the actual native owner's current MQ inventory. A physical close
    /// can precede a refused pure detach; this overrides only the diagnostic
    /// client gauge, never changes accepted source or cleanup authority.
    #[must_use]
    pub fn with_native_clients(mut self, clients: usize) -> Self {
        self.set(Metric::Clients, clients);
        self
    }
    /// Add disjoint original domains. The caller must not merge the same domain
    /// twice; this snapshot conveys no proof or operation authority.
    pub fn merge(&mut self, other: &Self) {
        self.overflowed |= other.overflowed;
        for (total, value) in self.values.iter_mut().zip(&other.values) {
            if let Some(next) = total.checked_add(*value) {
                *total = next;
            } else {
                self.overflowed = true;
            }
        }
    }
    /// Preserve a retired disjoint domain's cumulative events while discarding
    /// resource gauges which no longer describe a live generation.
    #[must_use]
    pub fn into_history(mut self) -> Self {
        for (value, gauge) in self.values.iter_mut().zip(GAUGES) {
            if gauge {
                *value = 0;
            }
        }
        self
    }
    pub(crate) fn set(&mut self, metric: Metric, value: usize) {
        if let Ok(value) = u64::try_from(value) {
            self.values[metric as usize] = value;
        } else {
            self.overflowed = true;
        }
    }
}
impl Default for Snapshot {
    fn default() -> Self {
        Self::new()
    }
}
pub(crate) struct Store {
    values: [Cell<u64>; COUNT],
    overflowed: Cell<bool>,
}
impl Store {
    pub(crate) const fn new() -> Self {
        Self {
            values: [const { Cell::new(0) }; COUNT],
            overflowed: Cell::new(false),
        }
    }
    pub(crate) fn add(&self, metric: Metric, amount: u64) {
        let slot = &self.values[metric as usize];
        if let Some(next) = slot.get().checked_add(amount) {
            slot.set(next)
        } else {
            self.overflowed.set(true)
        }
    }
    #[cfg(feature = "peer-engine")]
    pub(crate) fn bytes(&self, metric: Metric, amount: usize) {
        if let Ok(amount) = u64::try_from(amount) {
            self.add(metric, amount)
        } else {
            self.overflowed.set(true)
        }
    }
    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            values: core::array::from_fn(|i| self.values[i].get()),
            overflowed: self.overflowed.get(),
        }
    }
}
impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

// Service/Book retain exclusive mutable ownership and marker-only domains.
// Diagnostics must not change their original Send/Sync token/owner boundary.
pub(crate) struct OwnedStore {
    values: [u64; COUNT],
    overflowed: bool,
}
impl OwnedStore {
    pub(crate) const fn new() -> Self {
        Self {
            values: [0; COUNT],
            overflowed: false,
        }
    }
    pub(crate) fn add(&mut self, metric: Metric, amount: u64) {
        self.update(metric, |value| value.checked_add(amount));
    }
    #[cfg(feature = "peer-engine")]
    pub(crate) fn change(&mut self, gauge: Gauge, change: GaugeChange) {
        self.update(gauge.0, |value| match change {
            GaugeChange::Added => value.checked_add(1),
            GaugeChange::Removed => value.checked_sub(1),
        });
    }
    fn update(&mut self, metric: Metric, change: impl FnOnce(u64) -> Option<u64>) {
        let slot = &mut self.values[metric as usize];
        if let Some(next) = change(*slot) {
            *slot = next
        } else {
            self.overflowed = true
        }
    }
    pub(crate) fn bytes(&mut self, metric: Metric, amount: usize) {
        if let Ok(amount) = u64::try_from(amount) {
            self.add(metric, amount)
        } else {
            self.overflowed = true
        }
    }
    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            values: self.values,
            overflowed: self.overflowed,
        }
    }
}
