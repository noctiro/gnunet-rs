//! Deferred live notifications, independent of the active response.

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;
#[cfg(feature = "alloc")]
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque};
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use gnunet_types::Rejected;
#[cfg(feature = "alloc")]
use gnunet_wire::official::SharedFrame;
use gnunet_wire::official::peerstore::RecordEncoding;

#[cfg(feature = "alloc")]
use super::frames::SharedRecordFrame;
use super::{
    Record, ReplyBody,
    buffer::{BorrowedBytes, RecordBytes},
    record_envelope,
};

/// A caller-owned frame buffer for a deferred monitor update.
#[derive(Debug)]
pub struct MonitorSlot<'a>(BorrowedBytes<'a>);

impl<'a> MonitorSlot<'a> {
    /// Supply storage for one complete encoded RECORD.
    #[must_use]
    pub const fn new(buffer: &'a mut [u8]) -> Self {
        Self(BorrowedBytes::new(buffer))
    }
}

/// Per-connection limits for deferred live notifications.
///
/// A zero bound disables deferred updates.
#[derive(Clone, Copy, Debug)]
pub struct MonitorQueueLimits {
    /// Maximum number of deferred RECORDs.
    pub records: usize,
    /// Maximum retained backing bytes, including unused shared buffer capacity.
    pub bytes: usize,
}

impl Default for MonitorQueueLimits {
    fn default() -> Self {
        Self {
            records: super::MAX_ROUND as usize,
            bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug)]
enum Slots<'a> {
    None,
    Borrowed {
        slots: &'a mut [MonitorSlot<'a>],
        head: usize,
        len: usize,
    },
    #[cfg(feature = "alloc")]
    Growing(VecDeque<OwnedNotice>),
}

#[derive(Debug)]
pub(super) struct MonitorQueue<'a> {
    slots: Slots<'a>,
    retained: usize,
}

impl<'a> MonitorQueue<'a> {
    pub(super) const fn empty() -> Self {
        Self {
            slots: Slots::None,
            retained: 0,
        }
    }

    pub(super) const fn borrowed(slots: &'a mut [MonitorSlot<'a>]) -> Self {
        Self {
            slots: Slots::Borrowed {
                slots,
                head: 0,
                len: 0,
            },
            retained: 0,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn growing() -> Self {
        Self {
            slots: Slots::Growing(VecDeque::new()),
            retained: 0,
        }
    }

    fn len(&self) -> usize {
        match &self.slots {
            Slots::None => 0,
            Slots::Borrowed { len, .. } => *len,
            #[cfg(feature = "alloc")]
            Slots::Growing(queue) => queue.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn push(
        &mut self,
        notice: &mut Notice<'_>,
        limits: MonitorQueueLimits,
        _frame_limit: usize,
    ) -> Result<(), Error> {
        let remaining = limits.bytes.saturating_sub(self.retained);
        let length = notice.encoded_len();
        if self.len() >= limits.records || length > remaining {
            return Err(Error::Capacity);
        }
        let retained = match &mut self.slots {
            Slots::None => return Err(Error::Capacity),
            Slots::Borrowed { slots, head, len } => {
                if *len == slots.len() {
                    return Err(Error::Capacity);
                }
                let tail = (*head + *len) % slots.len();
                slots[tail].0.retain(length, |out| notice.encode(out))?;
                *len += 1;
                length
            }
            #[cfg(feature = "alloc")]
            Slots::Growing(queue) => {
                let frame = notice.retain(_frame_limit.min(remaining))?;
                let bytes = frame.retained_bytes();
                try_reserve_bounded_deque(queue, limits.records, 1)?;
                queue.push_back(frame);
                bytes
            }
        };
        self.retained += retained;
        Ok(())
    }

    pub(super) fn promote(&mut self, active: &mut RecordBytes<'_>) -> Result<ReplyBody, Error> {
        let (charge, reply) = match &mut self.slots {
            Slots::None => return Err(Error::NotReady),
            Slots::Borrowed { slots, head, len } => {
                if *len == 0 {
                    return Err(Error::NotReady);
                }
                let bytes = &mut slots[*head].0;
                let frame = bytes.as_slice();
                let charge = frame.len();
                active.retain(charge, |out| {
                    out.copy_from_slice(frame);
                    Ok(())
                })?;
                bytes.clear();
                *head = (*head + 1) % slots.len();
                *len -= 1;
                (charge, ReplyBody::Record)
            }
            #[cfg(feature = "alloc")]
            Slots::Growing(queue) => {
                let frame = queue.pop_front().ok_or(Error::NotReady)?;
                let charge = frame.retained_bytes();
                let reply = match frame.stage(active) {
                    Ok(reply) => reply,
                    Err(Rejected { reason, value }) => {
                        queue.push_front(value);
                        return Err(reason);
                    }
                };
                reclaim_sparse_deque(queue);
                (charge, reply)
            }
        };
        self.retained -= charge;
        Ok(reply)
    }

    pub(super) fn clear(&mut self) {
        match &mut self.slots {
            Slots::None => {}
            Slots::Borrowed { slots, head, len } => {
                while *len != 0 {
                    slots[*head].0.clear();
                    *head = (*head + 1) % slots.len();
                    *len -= 1;
                }
                *head = 0;
            }
            #[cfg(feature = "alloc")]
            Slots::Growing(queue) => *queue = VecDeque::new(),
        }
        self.retained = 0;
    }
}

#[cfg(feature = "alloc")]
#[derive(Debug)]
enum OwnedNotice {
    Contiguous(SharedFrame),
    Segmented(SharedRecordFrame),
}

#[cfg(feature = "alloc")]
impl OwnedNotice {
    fn stage(self, active: &mut RecordBytes<'_>) -> Result<ReplyBody, Rejected<Self>> {
        match self {
            Self::Contiguous(frame) => active
                .retain_shared(frame)
                .map(|()| ReplyBody::Record)
                .map_err(|Rejected { reason, value }| Rejected {
                    reason,
                    value: Self::Contiguous(value),
                }),
            Self::Segmented(frame) => Ok(ReplyBody::SharedRecord(frame)),
        }
    }

    fn retained_bytes(&self) -> usize {
        match self {
            Self::Contiguous(frame) => frame.retained_bytes(),
            Self::Segmented(frame) => frame.retained_bytes(),
        }
    }
}

/// Encode a shared frame only if an eligible growing subscriber needs one.
pub(super) struct Notice<'a> {
    record: RecordEncoding<'a>,
    #[cfg(feature = "alloc")]
    backing: Option<&'a SharedFrame>,
    #[cfg(feature = "alloc")]
    shared: Option<SharedRecordFrame>,
    #[cfg(feature = "alloc")]
    compact: Option<SharedFrame>,
}

impl<'a> Notice<'a> {
    pub(super) fn new(record: Record<'a>) -> Result<Self, Error> {
        Ok(Self {
            record: record_envelope(0, record).prepare_record()?,
            #[cfg(feature = "alloc")]
            backing: None,
            #[cfg(feature = "alloc")]
            shared: None,
            #[cfg(feature = "alloc")]
            compact: None,
        })
    }

    pub(super) const fn encoded_len(&self) -> usize {
        self.record.encoded_len()
    }

    fn encode(&self, bytes: &mut [u8]) -> Result<(), Error> {
        self.record.encode(bytes).map(|_| ())
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn with_backing(mut self, store: &'a SharedFrame) -> Self {
        self.backing = Some(store);
        self
    }

    pub(super) fn stage(&mut self, active: &mut RecordBytes<'_>) -> Result<ReplyBody, Error> {
        #[cfg(feature = "alloc")]
        if active.is_growing() {
            return self
                .retain(active.limit())?
                .stage(active)
                .map_err(|rejected| rejected.reason);
        }
        active.retain_record(&self.record)?;
        Ok(ReplyBody::Record)
    }

    #[cfg(feature = "alloc")]
    fn retain(&mut self, limit: usize) -> Result<OwnedNotice, Error> {
        if self.encoded_len() > limit {
            return Err(Error::Capacity);
        }
        if let Some(backing) = self.backing
            && SharedRecordFrame::fits(backing, limit)
        {
            let frame = match &mut self.shared {
                Some(frame) => frame,
                slot @ None => slot.insert(SharedRecordFrame::from_store(&self.record, backing)?),
            };
            if frame.retained_bytes() <= limit {
                return Ok(OwnedNotice::Segmented(frame.clone()));
            }
        }
        let frame = match &mut self.compact {
            Some(frame) => frame,
            slot @ None => slot.insert(
                SharedFrame::try_new(self.record.encode_owned()?)
                    .map_err(|rejected| rejected.reason)?,
            ),
        };
        if frame.retained_bytes() > limit {
            return Err(Error::Capacity);
        }
        Ok(OwnedNotice::Contiguous(frame.clone()))
    }
}
