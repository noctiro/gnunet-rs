//! Delivery of original GAP results to local return paths.

use super::{Path, Ref, Router, Target, frame_storage::Slot};
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, OwnedFrame};
use gnunet_wire::official::{fs::CLIENT_PUT_PREFIX, fs_gap::PUT_PREFIX};

pub(super) const CLIENT_REPLY_HEADROOM: usize = CLIENT_PUT_PREFIX - PUT_PREFIX;

struct Delivery {
    slot: usize,
    route: Ref,
    tag: u64,
    serial: u64,
    terminal: bool,
}

impl<'id, 'bytes> Router<'id, '_, 'bytes> {
    fn pending_local(&self, path: Path<'id>) -> Result<Option<Delivery>, Error> {
        let slot = self.path(path)?.slot;
        let ret = self.paths[slot].record.ok_or(Error::StaleGeneration)?;
        let q = self.query(ret.route)?;
        let Target::Local(tag) = ret.target else {
            return Err(Error::InvalidInput);
        };
        if ret.done
            || q.retiring
            || !self.routes[ret.route.slot].result.has_result()
            || ret.delivered == q.result_serial
        {
            return Ok(None);
        }
        Ok(Some(Delivery {
            slot,
            route: ret.route,
            tag,
            serial: q.result_serial,
            terminal: q.terminal,
        }))
    }

    /// Inspect an available positive. Borrowed users admit it to the original
    /// consumer before calling [`Self::commit_local`].
    pub fn local_result(&self, path: Path<'id>) -> Result<Option<(u64, &[u8])>, Error> {
        Ok(self.pending_local(path)?.map(|delivery| {
            (
                delivery.tag,
                self.routes[delivery.route.slot].result.as_slice(),
            )
        }))
    }

    /// Commit local delivery after the consumer has retained the result.
    pub fn commit_local(&mut self, path: Path<'id>) -> Result<(), Error> {
        self.deliver_local(path, |_, _| Ok(()))
    }

    /// Transfer the exact original GAP PUT to the local consumer and commit
    /// delivery. Move the allocation when this is its last consumer. Copy
    /// borrowed storage or results still needed by other return paths.
    ///
    /// # Errors
    /// Rejects an invalid path or an unavailable result. A failed copy leaves
    /// the result pending.
    #[cfg(feature = "alloc")]
    pub fn take_local_result(&mut self, path: Path<'id>) -> Result<OwnedFrame, Error> {
        self.deliver_local(path, |result, release| {
            if release && let Some(frame) = result.take_owned() {
                return Ok(frame);
            }
            Ok(FrameBuffer::copy_from(result.as_slice(), CLIENT_REPLY_HEADROOM)?.freeze())
        })
    }

    fn deliver_local<T>(
        &mut self,
        path: Path<'id>,
        retain: impl FnOnce(&mut Slot<'bytes>, bool) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let delivery = self.pending_local(path)?.ok_or(Error::NotReady)?;
        let release = self.positive_consumed(delivery.route, delivery.serial, Some(delivery.slot));
        let ret = self.paths[delivery.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        let result = retain(&mut self.routes[delivery.route.slot].result, release)?;
        ret.delivered = delivery.serial;
        ret.done = delivery.terminal;
        if release {
            self.clear_positive(delivery.route);
        }
        Ok(result)
    }
}
