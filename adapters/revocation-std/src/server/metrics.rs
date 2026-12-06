//! REVOCATION callback counters and their official STATISTICS keys.

/// One cumulative source coordinate. Connections and disconnections contribute
/// opposite signed deltas to the same official key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Metric {
    /// CORE peer connection.
    Connected,
    /// CORE peer disconnection.
    Disconnected,
    /// A SETU callback carried an unsupported element kind.
    UnsupportedRevocation,
    /// A SETU callback carried a revocation, regardless of its later validation.
    ReceivedRevocation,
    /// A SETU operation failed.
    FailedUnion,
    /// A SETU operation completed.
    CompletedUnion,
}

impl Metric {
    /// All source coordinates in snapshot order.
    pub const ALL: [Self; 6] = [
        Self::Connected,
        Self::Disconnected,
        Self::UnsupportedRevocation,
        Self::ReceivedRevocation,
        Self::FailedUnion,
        Self::CompletedUnion,
    ];

    /// Number of source coordinates.
    pub const COUNT: usize = Self::ALL.len();

    /// Position in the source snapshot.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Official key shared by this coordinate's positive and negative contributions.
    pub const fn key(self) -> &'static [u8] {
        match self {
            Self::Connected | Self::Disconnected => b"# peers connected",
            Self::UnsupportedRevocation => b"# unsupported revocations received via set union",
            Self::ReceivedRevocation => b"# revocation messages received via set union",
            Self::FailedUnion => b"# revocation set unions failed",
            Self::CompletedUnion => b"# revocation set unions completed",
        }
    }

    /// Positive coordinate on the same key, if this coordinate tracks decrements.
    pub const fn decrement_of(self) -> Option<Self> {
        match self {
            Self::Disconnected => Some(Self::Connected),
            _ => None,
        }
    }
}

/// Actual cumulative observations. Saturated coordinates remain lower bounds.
#[derive(Clone, Copy, Debug, Default)]
pub struct Metrics {
    values: [u64; Metric::COUNT],
}

impl Metrics {
    /// Cumulative contributions in [`Metric::ALL`] order.
    pub const fn values(&self) -> &[u64; Metric::COUNT] {
        &self.values
    }

    pub(super) fn record(&mut self, metric: Metric) {
        let value = &mut self.values[metric.index()];
        *value = value.saturating_add(1);
    }
}
