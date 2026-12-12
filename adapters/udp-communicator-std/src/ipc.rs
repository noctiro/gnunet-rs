//! TRANSPORT IPC framing and retained UDP effect budgets.
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Framed, Limits},
};
use gnunet_types::Error;
use gnunet_udp_communicator_core::wire;
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE,
    communicator::{INCOMING_PREFIX, MAX_INCOMING},
};

/// Largest receive batch: up to two ACK notifications, one application message,
/// and one queue advertisement.
pub(crate) const RECEIVE_EFFECT_FRAMES: usize = 4;

/// Explicit retained effect and IPC I/O resources. These are local policy.
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    /// Retained domain-effect frames, excluding one original MQ write cursor.
    pub frames: usize,
    /// Retained domain-effect wire bytes, including each reserved SEND result.
    /// Native RX, staging and erased result, ACK and incoming spares are separate.
    pub bytes: usize,
    /// Maximum bytes offered by each native IPC read/write.
    pub io_slice: usize,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            frames: 32,
            bytes: 128 * 1024,
            io_slice: MAX_MESSAGE_SIZE,
        }
    }
}

impl Capacity {
    pub(crate) fn validate(self) -> Result<CheckedCapacity, Error> {
        if self.frames < RECEIVE_EFFECT_FRAMES
            || self.bytes < MAX_MESSAGE_SIZE
            || self.io_slice == 0
        {
            return Err(Error::InvalidInput);
        }
        Ok(CheckedCapacity(self))
    }
}

/// The effect budget admitted by an owner for an original or replacement MQ.
#[derive(Clone, Copy)]
pub(crate) struct CheckedCapacity(Capacity);

impl CheckedCapacity {
    pub(crate) const fn frames(self) -> usize {
        self.0.frames
    }

    pub(crate) const fn bytes(self) -> usize {
        self.0.bytes
    }

    pub(crate) fn frame_transport<T: Copy>(
        self,
        connection: Connection,
    ) -> Result<Framed<T>, Error> {
        Framed::new(
            connection,
            Limits {
                frame_bytes: MAX_MESSAGE_SIZE,
                ordinary: Budget {
                    frames: 1,
                    bytes: MAX_MESSAGE_SIZE,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: self.0.io_slice,
            },
        )
    }
}

/// Pre-authentication IPC bound; the original ciphertext has its own limit.
pub(crate) const fn incoming_frame_bound(datagram_bytes: usize) -> Option<usize> {
    let payload_bound = datagram_bytes.saturating_sub(wire::PREFIX);
    if payload_bound > MAX_INCOMING {
        return None;
    }
    Some(INCOMING_PREFIX + payload_bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_wrapper_accepts_exact_wire_maximum() {
        let at_limit = wire::PREFIX + MAX_INCOMING;
        assert_eq!(incoming_frame_bound(at_limit), Some(MAX_MESSAGE_SIZE));
        assert_eq!(incoming_frame_bound(at_limit + 1), None);
    }
}
