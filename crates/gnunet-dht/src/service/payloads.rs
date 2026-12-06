//! Immutable block storage shared by cache rows, PUT intents and peer jobs.
use super::{
    OutputBytes,
    storage::retained::{Interest, Retained},
};
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, OwnedFrame};

/// One original interest in a stored block. Only its pool can add an interest.
#[must_use = "a payload interest belongs to a consumer until released to the pool"]
pub(super) struct Payload(Option<Interest<OutputBytes>>);

pub(super) struct PreparedPayload(Reservation);

enum Reservation {
    Pending(OutputBytes),
    Installed(Payload),
}

impl PreparedPayload {
    pub(super) fn capacity(&self, pool: &Payloads) -> usize {
        match &self.0 {
            Reservation::Pending(bytes) => bytes.retained_bytes(),
            Reservation::Installed(payload) => pool.capacity(payload),
        }
    }

    pub(super) fn bytes<'a>(&'a self, pool: &'a Payloads) -> &'a [u8] {
        match &self.0 {
            Reservation::Pending(bytes) => bytes.bytes(),
            Reservation::Installed(payload) => pool.bytes(payload),
        }
    }

    /// Export immutable backing before installing the original pool interest.
    /// The local output queue charges wire bytes, so hidden capacity must stay
    /// with the pool and the receiver of such a body copies its visible bytes.
    pub(super) fn try_share_compact_output(&mut self) -> Result<Option<OutputBytes>, Error> {
        match &self.0 {
            Reservation::Pending(bytes) => self.try_share_pending(bytes.len()),
            Reservation::Installed(_) => Ok(None),
        }
    }

    /// The receiving owner charges the complete backing, including headroom.
    pub(super) fn try_share_pending(
        &mut self,
        backing_limit: usize,
    ) -> Result<Option<OutputBytes>, Error> {
        let Reservation::Pending(bytes) = &mut self.0 else {
            return Ok(None);
        };
        if bytes.len() == 0 || bytes.retained_bytes() > backing_limit {
            return Ok(None);
        }
        #[cfg(feature = "shared-frame")]
        {
            bytes.try_share().map(Some)
        }
        #[cfg(not(feature = "shared-frame"))]
        {
            Ok(None)
        }
    }

    /// Add an interest at the cache commit point. Once installed, the original
    /// interest must be moved to its prepared network operation.
    pub(super) fn share(&mut self, pool: &mut Payloads) -> Payload {
        let original = match core::mem::replace(&mut self.0, Reservation::Installed(Payload(None)))
        {
            Reservation::Pending(bytes) => pool.install(bytes),
            Reservation::Installed(payload) => payload,
        };
        let shared = pool.retain(&original);
        self.0 = Reservation::Installed(original);
        shared
    }
}

#[derive(Default)]
pub(super) struct Payloads {
    bytes: Retained<OutputBytes>,
}

impl Payloads {
    /// Reserve the slot and copy the block before committing any protocol state.
    /// An operation has at most one prepared block; removals never revoke its slot.
    pub(super) fn prepare(&mut self, bytes: &[u8]) -> Result<PreparedPayload, Error> {
        self.reserve(bytes.len())?;
        OwnedFrame::copy_from(bytes)
            .map(OutputBytes::owned)
            .map(Reservation::Pending)
            .map(PreparedPayload)
    }

    /// Take compact owned bytes. Peer jobs charge wire bytes, so discard any
    /// spare capacity before retaining a block behind network backpressure.
    pub(super) fn prepare_owned(&mut self, bytes: Vec<u8>) -> Result<PreparedPayload, Error> {
        if bytes.capacity() > bytes.len() {
            return self.prepare(&bytes);
        }
        self.reserve(bytes.len())?;
        let frame = OwnedFrame::new(bytes);
        Ok(PreparedPayload(Reservation::Pending(OutputBytes::owned(
            frame,
        ))))
    }

    /// Take the block suffix when its entire receive allocation fits. On
    /// refusal, the original frame stays with the receiver for retry.
    pub(super) fn prepare_suffix(
        &mut self,
        mut input: FrameInput<'_>,
        offset: usize,
        quota: usize,
        transfer_limit: usize,
    ) -> Result<PreparedPayload, Error> {
        let len = input
            .bytes()
            .len()
            .checked_sub(offset)
            .ok_or(Error::Truncated)?;
        if len > quota {
            return Err(Error::Capacity);
        }
        if len == 0 {
            return self.prepare(&[]);
        }
        self.reserve(len)?;
        input.skip_prefix(offset)?;
        let bytes =
            if let Some(frame) = input.take_buffer(0..=usize::MAX, quota.min(transfer_limit)) {
                frame.freeze()
            } else {
                let bytes = OwnedFrame::copy_from(input.bytes())?;
                if bytes.retained_bytes() > quota {
                    return Err(Error::Capacity);
                }
                bytes
            };
        Ok(PreparedPayload(Reservation::Pending(OutputBytes::owned(
            bytes,
        ))))
    }

    fn reserve(&mut self, len: usize) -> Result<(), Error> {
        if len != 0 {
            self.bytes.reserve()?;
        }
        Ok(())
    }

    /// Install the prepared block without another allocation.
    pub(super) fn store(&mut self, prepared: PreparedPayload) -> Payload {
        match prepared.0 {
            Reservation::Pending(bytes) => self.install(bytes),
            Reservation::Installed(payload) => payload,
        }
    }

    fn install(&mut self, bytes: OutputBytes) -> Payload {
        if bytes.bytes().is_empty() {
            return Payload(None);
        }
        Payload(Some(self.bytes.install(bytes)))
    }

    pub(super) fn retain(&mut self, payload: &Payload) -> Payload {
        Payload(
            payload
                .0
                .as_ref()
                .map(|interest| self.bytes.retain(interest)),
        )
    }

    pub(super) fn release(&mut self, payload: Payload) {
        if let Some(interest) = payload.0 {
            self.bytes.release(interest);
        }
    }

    pub(super) fn bytes(&self, payload: &Payload) -> &[u8] {
        self.frame(payload).map_or(&[], OutputBytes::bytes)
    }

    pub(super) fn capacity(&self, payload: &Payload) -> usize {
        self.frame(payload).map_or(0, OutputBytes::retained_bytes)
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_share(&mut self, payload: &Payload) -> Result<OutputBytes, Error> {
        let interest = payload.0.as_ref().ok_or(Error::NotFound)?;
        self.bytes
            .get_mut(interest)
            .ok_or(Error::NotFound)?
            .try_share()
    }

    fn frame(&self, payload: &Payload) -> Option<&OutputBytes> {
        self.bytes.get(payload.0.as_ref()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{Cache, Limits, Reply, ValidatedBlock};
    use gnunet_wire::official::{FrameBuffer, dht::Path};

    #[test]
    fn cache_and_forwarding_each_keep_the_original_allocation_alive() -> Result<(), Error> {
        let payload = [0x53; 4096];
        let block: ValidatedBlock<'_> = ValidatedBlock {
            reply: Reply {
                key: &[8; 64],
                kind: 8,
                options: 0,
                expiration: 10,
                payload: &payload,
                put: Path::empty(),
                get: Path::empty(),
                truncated: None,
            },
            hash: gnunet_hash::hash512(&payload),
        };
        for expire_first in [true, false] {
            let mut cache = Cache::new(Limits::default())?;
            let mut pool = Payloads::default();
            let mut frame = FrameBuffer::copy_from(&payload, 88)?;
            let original = frame.as_ptr();
            let charge = frame.retained_bytes();
            let mut offer = pool.prepare_suffix(frame.input(), 0, charge, charge)?;
            assert!(frame.is_empty());
            assert!(cache.store(&block, 0, &mut pool, Some(&mut offer)));
            let sending = pool.store(offer);
            let row = cache
                .exact_at(block.reply.key, block.reply.kind, 0)?
                .next()
                .ok_or(Error::NotFound)?;
            assert_eq!(pool.bytes(&row.payload).as_ptr(), original);
            assert_eq!(pool.bytes(&sending).as_ptr(), original);
            assert_eq!(cache.payload_bytes(), charge);
            if expire_first {
                cache.expire(11, &mut pool);
                assert_eq!(cache.payload_bytes(), 0);
                assert_eq!(pool.bytes(&sending), payload);
                pool.release(sending);
            } else {
                pool.release(sending);
                let row = cache
                    .exact_at(block.reply.key, block.reply.kind, 0)?
                    .next()
                    .ok_or(Error::NotFound)?;
                assert_eq!(pool.bytes(&row.payload), payload);
                cache.clear(&mut pool);
            }
            assert!(pool.bytes.is_empty());
        }
        Ok(())
    }
}
