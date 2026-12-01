//! Owned frames for external storage workers and native send queues.

use super::{
    Client, Envelope, Output, Pending, ReplyBody, Request, Response, Row, Scan, Service, Store,
    record_envelope,
};
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameInput, FrameParts, FrameView, OwnedFrame, SharedFrame, SharedFrameTail,
    peerstore::RECORD_PREFIX,
};

/// The original validated STORE bytes that a worker can retain after MQ loss.
#[derive(Debug)]
pub struct StoreFrame {
    bytes: SharedFrame,
    canonical_tail: bool,
}

impl StoreFrame {
    /// Borrow the original immutable storage for a backend that can retain it.
    #[must_use]
    pub const fn backing(&self) -> &SharedFrame {
        &self.bytes
    }

    /// Borrow the original request metadata and opaque record.
    ///
    /// # Errors
    ///
    /// Returns a codec error if the retained bytes cannot be decoded as STORE.
    pub fn envelope(&self) -> Result<Envelope<'_>, Error> {
        decode_store(&self.bytes)
    }
}

fn decode_store(store: &SharedFrame) -> Result<Envelope<'_>, Error> {
    let Request::Store(envelope) = Request::decode(store.bytes())? else {
        return Err(Error::InvalidInput);
    };
    Ok(envelope)
}

/// An original scanned backend row with its canonical stored record bytes.
#[derive(Debug)]
pub struct ScanRow {
    sequence: u64,
    store: SharedFrame,
}

impl ScanRow {
    /// Retain a scanned row in its canonical STORE representation.
    ///
    /// # Errors
    ///
    /// Refuses missing or padded key fields and malformed STORE bytes.
    pub fn from_store(sequence: u64, store: SharedFrame) -> Result<Self, Error> {
        let envelope = decode_store(&store)?;
        if envelope.record.subsystem.is_none()
            || envelope.record.key.is_none()
            || Request::Store(envelope).encoded_len()? != store.bytes().len()
        {
            return Err(Error::Malformed);
        }
        Ok(Self { sequence, store })
    }
}

#[derive(Clone, Debug)]
pub(super) struct SharedRecordFrame {
    prefix: SharedFrame,
    tail: SharedFrameTail,
}

impl SharedRecordFrame {
    fn from_store(envelope: Envelope<'_>, store: &SharedFrame) -> Result<Self, Error> {
        let prefix = envelope.record_prefix()?;
        let tail = store.tail(RECORD_PREFIX).ok_or(Error::Truncated)?;
        FrameParts::new(&prefix, tail.bytes())?;
        let prefix = SharedFrame::try_new(OwnedFrame::copy_from(&prefix)?)
            .map_err(|rejected| rejected.reason)?;
        Ok(Self { prefix, tail })
    }

    pub(super) fn parts(&self) -> Result<FrameParts<'_>, Error> {
        FrameParts::new(self.prefix.bytes(), self.tail.bytes())
    }
}

struct StoreBackedReply<'a> {
    source: &'a SharedFrame,
    envelope: Envelope<'a>,
    shared: Option<SharedRecordFrame>,
}

impl<'a> StoreBackedReply<'a> {
    fn new(rid: u32, source: &'a SharedFrame) -> Result<Self, Error> {
        Ok(Self {
            source,
            envelope: record_envelope(rid, decode_store(source)?.record),
            shared: None,
        })
    }

    fn share(&mut self) -> Result<SharedRecordFrame, Error> {
        let frame = match &mut self.shared {
            Some(frame) => frame,
            None => self
                .shared
                .insert(SharedRecordFrame::from_store(self.envelope, self.source)?),
        };
        Ok(frame.clone())
    }
}

/// Immutable output storage to admit to a native send queue.
#[derive(Debug)]
pub enum OutputFrame<'a> {
    /// A contiguous reply, optionally backed by a shareable allocation.
    Contiguous(FrameView<'a>),
    /// A request-specific prefix and a shared view of the record tail.
    Segmented {
        /// The complete official RECORD header and field lengths.
        prefix: &'a SharedFrame,
        /// The original subsystem, key and value bytes.
        tail: &'a SharedFrameTail,
    },
}

impl<'id> Service<'id, '_, '_> {
    fn stage_store_record(
        &mut self,
        index: usize,
        reply: &mut StoreBackedReply<'_>,
    ) -> Result<(), Error> {
        if !self.clients.row(index)?.bytes.is_growing()
            || reply.source.retained_bytes() > self.record_capacity()
        {
            return self.enqueue(index, Response::Record(reply.envelope));
        }
        let serial = self.output_serial(index, reply.source.bytes().len())?;
        self.publish_reply(index, serial, ReplyBody::SharedRecord(reply.share()?))
    }

    fn notify_store_frame(&mut self, frame: &StoreFrame) -> Result<(), Error> {
        let mut reply = StoreBackedReply::new(0, frame.backing())?;
        let record = reply.envelope.record;
        if !frame.canonical_tail || frame.backing().retained_bytes() > self.record_capacity() {
            return self.notify(record);
        }
        self.notify_with(record, |service, index| {
            service.stage_store_record(index, &mut reply)
        })
    }
}

/// The original output token and immutable bytes with optional shared backing.
#[derive(Debug)]
pub struct PreparedFrame<'a, 'id> {
    /// Identity for the actual queue admission and write receipts.
    pub output: Output<'id>,
    /// The original reply in its retained storage.
    pub frame: OutputFrame<'a>,
}

impl<'id> Service<'id, '_, '_> {
    /// Admit a complete STORE and retain the same immutable bytes as the worker.
    ///
    /// Suitable receive storage moves into the frame after validation. Fixed
    /// client rows retain their copy in the caller's buffer.
    ///
    /// # Errors
    ///
    /// Refusal leaves the input, client, and effect state unchanged.
    pub fn begin_store_frame(
        &mut self,
        client: Client<'id>,
        input: &mut FrameInput<'_>,
    ) -> Result<(Store<'id>, StoreFrame), Error> {
        let Request::Store(envelope) = Request::decode(input.bytes())? else {
            return Err(Error::InvalidInput);
        };
        let (effect, canonical_len) = self.validate_store(client, envelope)?;
        let limit = self.record_capacity();
        let length = input.bytes().len();
        if length > limit {
            return Err(Error::TooLarge);
        }
        let bytes = self.retain_store(effect, |body| body.retain_input(input, limit))?;
        Ok((
            effect,
            StoreFrame {
                bytes,
                canonical_tail: length == canonical_len,
            },
        ))
    }

    /// Apply the actual worker outcome to the retained original STORE frame.
    ///
    /// # Errors
    ///
    /// A stale effect, conflicting frame, or unknown outcome cannot emit success.
    pub fn complete_store_frame(
        &mut self,
        effect: Store<'id>,
        frame: &StoreFrame,
        result: Result<u64, Error>,
    ) -> Result<(), Error> {
        let (index, state) = self.pending_store(effect)?;
        if !self.clients.row(index)?.bytes.matches(frame.backing()) {
            return Err(Error::Conflict);
        }
        self.apply_store(index, state, result, |service| {
            service.notify_store_frame(frame)
        })
    }

    /// Notify monitors after a confirmed worker commit whose original source detached.
    ///
    /// This uses the original STORE's backing and emits no STORE result.
    ///
    /// # Errors
    ///
    /// Returns an error if the original record cannot be decoded or staged.
    pub fn externally_committed_frame(&mut self, frame: &StoreFrame) -> Result<(), Error> {
        self.notify_store_frame(frame)
    }

    /// Apply one actual scan receipt and attach the original operation's ID.
    ///
    /// A growing slot can retain the original record tail when its backing
    /// fits the configured limit. The worker keeps its reference on refusal.
    ///
    /// # Errors
    ///
    /// Refuses stale effects, a busy output slot or a row that does not match
    /// the original selector and cursor.
    pub fn complete_scan_frame(
        &mut self,
        scan: Scan<'id>,
        result: Result<Option<&ScanRow>, Error>,
    ) -> Result<(), Error> {
        self.apply_scan(scan, result, |service, op, row| {
            let mut reply = StoreBackedReply::new(op.record_id(), &row.store)?;
            let record = Row {
                sequence: row.sequence,
                record: reply.envelope.record,
            };
            service.validate_scan_row(scan, record)?;
            service.stage_store_record(op.client, &mut reply)?;
            Ok(record.sequence)
        })
    }

    /// View the original pending reply without reporting queue admission.
    ///
    /// # Errors
    ///
    /// Returns a stale-generation error for a different or detached client.
    pub fn output_frame(
        &mut self,
        client: Client<'id>,
    ) -> Result<Option<PreparedFrame<'_, 'id>>, Error> {
        let index = self.index(client)?;
        let source = self.clients.row_mut(index)?;
        let Pending::Output(reply) = &source.pending else {
            return Ok(None);
        };
        Ok(Some(PreparedFrame {
            output: Output {
                client,
                serial: reply.serial,
            },
            frame: match &reply.body {
                ReplyBody::Record => OutputFrame::Contiguous(source.bytes.view()),
                ReplyBody::Control(frame) => {
                    OutputFrame::Contiguous(FrameView::borrowed(frame.as_slice()))
                }
                ReplyBody::SharedRecord(frame) => OutputFrame::Segmented {
                    prefix: &frame.prefix,
                    tail: &frame.tail,
                },
            },
        }))
    }
}
