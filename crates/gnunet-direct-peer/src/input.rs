//! One buffer shared by the held original and temporary reassembly decryption.

use gnunet_transport::direct::Delivery;
use gnunet_types::{Error, Rejected};
use zeroize::Zeroize;

struct Pending<'buf> {
    len: usize,
    delivery: Delivery<'buf>,
}

pub(super) struct Input<'buf> {
    bytes: &'buf mut [u8],
    pending: Option<Pending<'buf>>,
}

impl<'buf> Input<'buf> {
    pub(super) fn new(bytes: &'buf mut [u8]) -> Self {
        Self {
            bytes,
            pending: None,
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.bytes.len()
    }

    pub(super) fn is_available(&self) -> bool {
        self.pending.is_none()
    }

    pub(super) fn scratch(&mut self) -> Option<&mut [u8]> {
        if self.is_available() {
            Some(self.bytes)
        } else {
            None
        }
    }

    pub(super) fn retain(
        &mut self,
        frame: &[u8],
        delivery: Delivery<'buf>,
    ) -> Result<(), Rejected<Delivery<'buf>>> {
        let Some(scratch) = self.scratch() else {
            return Err(Rejected {
                value: delivery,
                reason: Error::Conflict,
            });
        };
        let Some(destination) = scratch.get_mut(..frame.len()) else {
            return Err(Rejected {
                value: delivery,
                reason: Error::Capacity,
            });
        };
        destination.copy_from_slice(frame);
        self.pending = Some(Pending {
            len: frame.len(),
            delivery,
        });
        Ok(())
    }

    pub(super) fn take(&mut self) -> Option<(Retained<'_>, Delivery<'buf>)> {
        let Pending { len, delivery } = self.pending.take()?;
        Some((Retained(&mut self.bytes[..len]), delivery))
    }
}

pub(super) struct Retained<'view>(&'view mut [u8]);

impl Retained<'_> {
    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        self.0
    }
}

impl Drop for Retained<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
