//! One pending device packet and the storage returned when it settles.

use super::tun;
use std::mem;
use tokio::time::Instant;

pub(super) enum TunInput {
    Idle(Vec<u8>),
    Native {
        packet: tun::Received,
        until: Instant,
    },
    Provider {
        storage: Vec<u8>,
        len: usize,
        until: Instant,
    },
}

impl TunInput {
    pub(super) fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Idle(_) => None,
            Self::Native { until, .. } | Self::Provider { until, .. } => Some(*until),
        }
    }

    pub(super) fn front(&self) -> Option<(&[u8], Instant)> {
        match self {
            Self::Idle(_) => None,
            Self::Native { packet, until } => Some((packet.bytes(), *until)),
            Self::Provider {
                storage,
                len,
                until,
            } => Some((&storage[..*len], *until)),
        }
    }

    pub(super) fn release(&mut self) {
        match self {
            Self::Idle(_) => {}
            Self::Native { .. } => *self = Self::default(),
            Self::Provider { storage, .. } => *self = Self::Idle(mem::take(storage)),
        }
    }
}

impl Default for TunInput {
    fn default() -> Self {
        Self::Idle(Vec::new())
    }
}
